package tracker

import (
	"encoding/binary"
	"testing"

	"github.com/sql-tap-ebpf/internal/capture"
	"github.com/sql-tap-ebpf/internal/event"
)

// buildPgMessage constructs a PostgreSQL wire protocol message.
// Format: 1 byte type + 4 byte length (includes self) + payload.
func buildPgMessage(typ byte, payload []byte) []byte {
	msg := make([]byte, 1+4+len(payload))
	msg[0] = typ
	binary.BigEndian.PutUint32(msg[1:5], uint32(4+len(payload)))
	copy(msg[5:], payload)
	return msg
}

// buildSimpleQuery builds a 'Q' message with the given SQL.
func buildSimpleQuery(sql string) []byte {
	payload := append([]byte(sql), 0) // null-terminated
	return buildPgMessage('Q', payload)
}

// buildCommandComplete builds a 'C' message with the given tag.
func buildCommandComplete(tag string) []byte {
	payload := append([]byte(tag), 0) // null-terminated
	return buildPgMessage('C', payload)
}

// buildReadyForQuery builds a 'Z' message with the given tx status byte.
func buildReadyForQuery(txStatus byte) []byte {
	return buildPgMessage('Z', []byte{txStatus})
}

// buildErrorResponse builds an 'E' (backend) message with severity, code, message.
func buildErrorResponse(severity, code, message string) []byte {
	var payload []byte
	// Severity field
	payload = append(payload, 'S')
	payload = append(payload, []byte(severity)...)
	payload = append(payload, 0)
	// Code field
	payload = append(payload, 'C')
	payload = append(payload, []byte(code)...)
	payload = append(payload, 0)
	// Message field
	payload = append(payload, 'M')
	payload = append(payload, []byte(message)...)
	payload = append(payload, 0)
	// Terminator
	payload = append(payload, 0)
	return buildPgMessage('E', payload)
}

// buildParse builds a 'P' message: stmt_name\0 query\0 int16(0 param types).
func buildParse(stmtName, query string) []byte {
	var payload []byte
	payload = append(payload, []byte(stmtName)...)
	payload = append(payload, 0)
	payload = append(payload, []byte(query)...)
	payload = append(payload, 0)
	// number of parameter type OIDs = 0
	payload = append(payload, 0, 0)
	return buildPgMessage('P', payload)
}

// buildBind builds a 'B' message: portal\0 stmt\0 int16(0 fmt codes) int16(nparams) params...
func buildBind(portal, stmtName string, params [][]byte) []byte {
	var payload []byte
	payload = append(payload, []byte(portal)...)
	payload = append(payload, 0)
	payload = append(payload, []byte(stmtName)...)
	payload = append(payload, 0)
	// 0 format codes
	payload = append(payload, 0, 0)
	// number of params
	np := make([]byte, 2)
	binary.BigEndian.PutUint16(np, uint16(len(params)))
	payload = append(payload, np...)
	for _, p := range params {
		lenBuf := make([]byte, 4)
		if p == nil {
			binary.BigEndian.PutUint32(lenBuf, 0xFFFFFFFF) // -1 = NULL
		} else {
			binary.BigEndian.PutUint32(lenBuf, uint32(len(p)))
		}
		payload = append(payload, lenBuf...)
		if p != nil {
			payload = append(payload, p...)
		}
	}
	return buildPgMessage('B', payload)
}

// buildExecute builds an 'E' (frontend Execute) message: portal\0 int32(max_rows).
func buildExecute(portal string, maxRows int32) []byte {
	var payload []byte
	payload = append(payload, []byte(portal)...)
	payload = append(payload, 0)
	mr := make([]byte, 4)
	binary.BigEndian.PutUint32(mr, uint32(maxRows))
	payload = append(payload, mr...)
	return buildPgMessage('E', payload)
}

func makeEvent(tgid uint32, pid uint32, fd int32, dir uint8, tsNS uint64, data []byte) *capture.SQLEvent {
	return &capture.SQLEvent{
		TimestampNS: tsNS,
		TGID:        tgid,
		PID:         pid,
		FD:          fd,
		Dir:         dir,
		Len:         uint32(len(data)),
		OrigLen:     uint32(len(data)),
		Data:        data,
	}
}

func TestSimpleQuery(t *testing.T) {
	tr := New()

	// Frontend: SimpleQuery
	qMsg := buildSimpleQuery("SELECT 1")
	results := tr.Process(makeEvent(100, 100, 5, 0, 1000, qMsg))
	if len(results) != 0 {
		t.Fatalf("expected 0 events from query, got %d", len(results))
	}

	// Backend: CommandComplete + ReadyForQuery
	ccMsg := buildCommandComplete("SELECT 1")
	rfqMsg := buildReadyForQuery('I')
	backendData := append(ccMsg, rfqMsg...)
	results = tr.Process(makeEvent(100, 100, 5, 1, 2000, backendData))

	if len(results) != 1 {
		t.Fatalf("expected 1 event, got %d", len(results))
	}

	ev := results[0]
	if ev.Query != "SELECT 1" {
		t.Errorf("expected query 'SELECT 1', got %q", ev.Query)
	}
	if ev.Op != event.OpQuery {
		t.Errorf("expected OpQuery, got %v", ev.Op)
	}
	if ev.RowsAffected != 1 {
		t.Errorf("expected RowsAffected=1, got %d", ev.RowsAffected)
	}
	if ev.Error != "" {
		t.Errorf("expected no error, got %q", ev.Error)
	}
	if ev.TGID != 100 {
		t.Errorf("expected TGID=100, got %d", ev.TGID)
	}
	if ev.FD != 5 {
		t.Errorf("expected FD=5, got %d", ev.FD)
	}
}

func TestExtendedQuery(t *testing.T) {
	tr := New()

	// Frontend: Parse
	parseMsg := buildParse("stmt1", "SELECT * FROM users WHERE id = $1")
	results := tr.Process(makeEvent(200, 200, 10, 0, 1000, parseMsg))
	if len(results) != 0 {
		t.Fatalf("expected 0 events from Parse, got %d", len(results))
	}

	// Frontend: Bind with params
	bindMsg := buildBind("", "stmt1", [][]byte{[]byte("42")})
	results = tr.Process(makeEvent(200, 200, 10, 0, 1500, bindMsg))
	if len(results) != 0 {
		t.Fatalf("expected 0 events from Bind, got %d", len(results))
	}

	// Frontend: Execute
	execMsg := buildExecute("", 0)
	results = tr.Process(makeEvent(200, 200, 10, 0, 2000, execMsg))
	if len(results) != 0 {
		t.Fatalf("expected 0 events from Execute, got %d", len(results))
	}

	// Backend: CommandComplete + ReadyForQuery
	ccMsg := buildCommandComplete("SELECT 1")
	rfqMsg := buildReadyForQuery('I')
	backendData := append(ccMsg, rfqMsg...)
	results = tr.Process(makeEvent(200, 200, 10, 1, 3000, backendData))

	if len(results) != 1 {
		t.Fatalf("expected 1 event, got %d", len(results))
	}

	ev := results[0]
	if ev.Op != event.OpExec {
		t.Errorf("expected OpExec, got %v", ev.Op)
	}
	if ev.Query != "SELECT * FROM users WHERE id = $1" {
		t.Errorf("unexpected query: %q", ev.Query)
	}
	if len(ev.Args) != 1 || ev.Args[0] != "42" {
		t.Errorf("expected args [42], got %v", ev.Args)
	}
}

func TestErrorResponse(t *testing.T) {
	tr := New()

	// Frontend: SimpleQuery
	qMsg := buildSimpleQuery("SELECT * FROM nonexistent")
	tr.Process(makeEvent(300, 300, 7, 0, 1000, qMsg))

	// Backend: ErrorResponse + ReadyForQuery
	errMsg := buildErrorResponse("ERROR", "42P01", "relation \"nonexistent\" does not exist")
	rfqMsg := buildReadyForQuery('I')
	backendData := append(errMsg, rfqMsg...)
	results := tr.Process(makeEvent(300, 300, 7, 1, 2000, backendData))

	if len(results) != 1 {
		t.Fatalf("expected 1 event, got %d", len(results))
	}

	ev := results[0]
	if ev.Error == "" {
		t.Fatal("expected error to be set")
	}
	if ev.Query != "SELECT * FROM nonexistent" {
		t.Errorf("unexpected query: %q", ev.Query)
	}
	expected := `ERROR: relation "nonexistent" does not exist (42P01)`
	if ev.Error != expected {
		t.Errorf("expected error %q, got %q", expected, ev.Error)
	}
}

func TestTransactionClassification(t *testing.T) {
	tests := []struct {
		sql    string
		wantOp event.Op
	}{
		{"BEGIN", event.OpBegin},
		{"begin", event.OpBegin},
		{"START TRANSACTION", event.OpBegin},
		{"COMMIT", event.OpCommit},
		{"commit", event.OpCommit},
		{"ROLLBACK", event.OpRollback},
		{"rollback", event.OpRollback},
	}

	for _, tt := range tests {
		t.Run(tt.sql, func(t *testing.T) {
			tr := New()

			qMsg := buildSimpleQuery(tt.sql)
			tr.Process(makeEvent(400, 400, 3, 0, 1000, qMsg))

			ccMsg := buildCommandComplete(tt.sql)
			rfqMsg := buildReadyForQuery('I')
			backendData := append(ccMsg, rfqMsg...)
			results := tr.Process(makeEvent(400, 400, 3, 1, 2000, backendData))

			if len(results) != 1 {
				t.Fatalf("expected 1 event, got %d", len(results))
			}
			if results[0].Op != tt.wantOp {
				t.Errorf("expected %v, got %v", tt.wantOp, results[0].Op)
			}
		})
	}
}

func TestMultipleQueriesSameConnection(t *testing.T) {
	tr := New()
	var allResults []*event.QueryEvent

	queries := []string{
		"SELECT 1",
		"INSERT INTO t VALUES (1)",
		"UPDATE t SET x = 2",
	}
	tags := []string{
		"SELECT 1",
		"INSERT 0 1",
		"UPDATE 1",
	}

	tsBase := uint64(1000)
	for i, sql := range queries {
		ts := tsBase + uint64(i*2000)

		// Frontend: SimpleQuery
		qMsg := buildSimpleQuery(sql)
		tr.Process(makeEvent(500, 500, 8, 0, ts, qMsg))

		// Backend: CommandComplete + ReadyForQuery
		ccMsg := buildCommandComplete(tags[i])
		rfqMsg := buildReadyForQuery('I')
		backendData := append(ccMsg, rfqMsg...)
		results := tr.Process(makeEvent(500, 500, 8, 1, ts+1000, backendData))
		allResults = append(allResults, results...)
	}

	if len(allResults) != 3 {
		t.Fatalf("expected 3 events, got %d", len(allResults))
	}

	for i, ev := range allResults {
		if ev.Query != queries[i] {
			t.Errorf("event %d: expected query %q, got %q", i, queries[i], ev.Query)
		}
	}

	// Verify rows affected
	if allResults[0].RowsAffected != 1 {
		t.Errorf("event 0: expected RowsAffected=1, got %d", allResults[0].RowsAffected)
	}
	if allResults[1].RowsAffected != 1 {
		t.Errorf("event 1: expected RowsAffected=1, got %d", allResults[1].RowsAffected)
	}
	if allResults[2].RowsAffected != 1 {
		t.Errorf("event 2: expected RowsAffected=1, got %d", allResults[2].RowsAffected)
	}
}
