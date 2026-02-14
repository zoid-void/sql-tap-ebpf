package tracker

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/sql-tap-ebpf/internal/capture"
	"github.com/sql-tap-ebpf/internal/event"
	"github.com/sql-tap-ebpf/internal/pgproto"
)

// connKey identifies a connection
type connKey struct {
	TGID uint32
	FD   int32
}

// connState holds per-connection state
type connState struct {
	frontend *pgproto.Framer // client → server
	backend  *pgproto.Framer // server → client

	// Extended query protocol state
	preparedStmts map[string]string // statement name → SQL query
	lastBoundStmt string           // statement name from last Bind
	lastParams    [][]byte         // params from last Bind

	// Pending request tracking
	pendingQuery string   // SQL of the in-flight query
	pendingArgs  []string // stringified args
	pendingOp    event.Op
	queryStart   time.Time // start time from eBPF timestamp

	validated bool // true once we've seen a valid PG message
	dead      bool // true if this connection is not PG traffic
	bytesIn   int  // bytes fed without a valid message (for garbage detection)
}

// Tracker processes raw eBPF events and emits QueryEvents.
type Tracker struct {
	mu       sync.Mutex
	conns    map[connKey]*connState
	bootNS   uint64    // first eBPF timestamp for time correlation
	bootTime time.Time
}

func New() *Tracker {
	return &Tracker{
		conns: make(map[connKey]*connState),
	}
}

// Process handles a raw SQLEvent and returns any completed QueryEvents.
func (t *Tracker) Process(ev *capture.SQLEvent) []*event.QueryEvent {
	t.mu.Lock()
	defer t.mu.Unlock()

	// Initialize time correlation on first event
	if t.bootNS == 0 {
		t.bootNS = ev.TimestampNS
		t.bootTime = time.Now()
	}

	key := connKey{TGID: ev.TGID, FD: ev.FD}
	cs := t.conns[key]
	if cs == nil {
		cs = &connState{
			frontend:      pgproto.NewFramer(),
			backend:       pgproto.NewFramer(),
			preparedStmts: make(map[string]string),
		}
		t.conns[key] = cs
	}

	// Skip connections already identified as non-PG traffic.
	if cs.dead {
		return nil
	}

	// Append data to the appropriate framer.
	// In the context of the DB server process:
	//   read  (dir=0) = data FROM client   = frontend messages
	//   write (dir=1) = data TO client     = backend messages
	if ev.Dir == 0 {
		cs.frontend.Append(ev.Data)
	} else {
		cs.backend.Append(ev.Data)
	}
	cs.bytesIn += len(ev.Data)

	// If we've buffered a lot of data without seeing valid PG messages,
	// mark this connection as dead (not PG traffic).
	if !cs.validated && cs.bytesIn > 32*1024 {
		cs.dead = true
		cs.frontend = nil
		cs.backend = nil
		return nil
	}

	var results []*event.QueryEvent

	// Process frontend messages
	for {
		msg := cs.frontend.Next()
		if msg == nil {
			break
		}
		cs.validated = true
		t.processFrontend(cs, msg, ev)
	}

	// Process backend messages
	for {
		msg := cs.backend.Next()
		if msg == nil {
			break
		}
		cs.validated = true
		qe := t.processBackend(cs, msg, ev)
		if qe != nil {
			results = append(results, qe)
		}
	}

	return results
}

func (t *Tracker) processFrontend(cs *connState, msg *pgproto.Message, ev *capture.SQLEvent) {
	switch msg.Type {
	case pgproto.MsgSimpleQuery:
		sq, err := pgproto.ParseSimpleQuery(msg)
		if err != nil {
			return
		}
		cs.pendingQuery = sq.SQL
		cs.pendingArgs = nil
		cs.pendingOp = classifyOp(sq.SQL)
		cs.queryStart = t.tsToTime(ev.TimestampNS)

	case pgproto.MsgParse:
		pm, err := pgproto.ParseParse(msg)
		if err != nil {
			return
		}
		cs.preparedStmts[pm.StatementName] = pm.Query

	case pgproto.MsgBind:
		bm, err := pgproto.ParseBind(msg)
		if err != nil {
			return
		}
		cs.lastBoundStmt = bm.StatementName
		cs.lastParams = bm.Params

	case 'E': // Execute (frontend)
		// Look up the query for the bound statement
		query := cs.preparedStmts[cs.lastBoundStmt]
		if query == "" {
			query = cs.preparedStmts[""] // unnamed statement
		}
		cs.pendingQuery = query
		cs.pendingOp = event.OpExec
		cs.pendingArgs = paramsToStrings(cs.lastParams)
		cs.queryStart = t.tsToTime(ev.TimestampNS)
	}
}

func (t *Tracker) processBackend(cs *connState, msg *pgproto.Message, ev *capture.SQLEvent) *event.QueryEvent {
	switch msg.Type {
	case pgproto.MsgCommandComplete:
		cc, err := pgproto.ParseCommandComplete(msg)
		if err != nil {
			return nil
		}
		if cs.pendingQuery == "" {
			return nil
		}
		now := t.tsToTime(ev.TimestampNS)
		qe := &event.QueryEvent{
			ID:           fmt.Sprintf("%d-%d-%d", ev.TGID, ev.FD, ev.TimestampNS),
			Op:           cs.pendingOp,
			Query:        cs.pendingQuery,
			Args:         cs.pendingArgs,
			StartTime:    cs.queryStart,
			Duration:     now.Sub(cs.queryStart),
			RowsAffected: cc.RowsAffected,
			TGID:         ev.TGID,
			PID:          ev.PID,
			FD:           ev.FD,
		}
		cs.pendingQuery = ""
		cs.pendingArgs = nil
		return qe

	case pgproto.MsgErrorResponse:
		er, err := pgproto.ParseErrorResponse(msg)
		if err != nil {
			return nil
		}
		if cs.pendingQuery == "" {
			return nil
		}
		now := t.tsToTime(ev.TimestampNS)
		qe := &event.QueryEvent{
			ID:        fmt.Sprintf("%d-%d-%d", ev.TGID, ev.FD, ev.TimestampNS),
			Op:        cs.pendingOp,
			Query:     cs.pendingQuery,
			Args:      cs.pendingArgs,
			StartTime: cs.queryStart,
			Duration:  now.Sub(cs.queryStart),
			Error:     fmt.Sprintf("%s: %s (%s)", er.Severity, er.Message, er.Code),
			TGID:      ev.TGID,
			PID:       ev.PID,
			FD:        ev.FD,
		}
		cs.pendingQuery = ""
		cs.pendingArgs = nil
		return qe

	case pgproto.MsgReadyForQuery:
		rq, _ := pgproto.ParseReadyForQuery(msg)
		if rq != nil {
			// If we still have a pending query but never saw CommandComplete,
			// the response was likely truncated (>16KB). Emit a synthetic event
			// so the query is still reported.
			if cs.pendingQuery != "" {
				now := t.tsToTime(ev.TimestampNS)
				qe := &event.QueryEvent{
					ID:        fmt.Sprintf("%d-%d-%d", ev.TGID, ev.FD, ev.TimestampNS),
					Op:        cs.pendingOp,
					Query:     cs.pendingQuery,
					Args:      cs.pendingArgs,
					StartTime: cs.queryStart,
					Duration:  now.Sub(cs.queryStart),
					TGID:      ev.TGID,
					PID:       ev.PID,
					FD:        ev.FD,
				}
				cs.pendingQuery = ""
				cs.pendingArgs = nil
				return qe
			}
			cs.pendingQuery = ""
			cs.pendingArgs = nil
		}
	}
	return nil
}

func (t *Tracker) tsToTime(tsNS uint64) time.Time {
	if t.bootNS == 0 {
		return time.Now()
	}
	delta := time.Duration(tsNS-t.bootNS) * time.Nanosecond
	return t.bootTime.Add(delta)
}

// RemoveConn cleans up state for a closed connection.
func (t *Tracker) RemoveConn(tgid uint32, fd int32) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.conns, connKey{TGID: tgid, FD: fd})
}

func classifyOp(sql string) event.Op {
	upper := strings.ToUpper(strings.TrimSpace(sql))
	switch {
	case strings.HasPrefix(upper, "BEGIN") || strings.HasPrefix(upper, "START TRANSACTION"):
		return event.OpBegin
	case strings.HasPrefix(upper, "COMMIT"):
		return event.OpCommit
	case strings.HasPrefix(upper, "ROLLBACK"):
		return event.OpRollback
	default:
		return event.OpQuery
	}
}

func paramsToStrings(params [][]byte) []string {
	if len(params) == 0 {
		return nil
	}
	result := make([]string, len(params))
	for i, p := range params {
		if p == nil {
			result[i] = "NULL"
		} else {
			result[i] = string(p)
		}
	}
	return result
}
