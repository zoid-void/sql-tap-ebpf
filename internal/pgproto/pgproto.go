package pgproto

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// MsgType is the single-byte message type identifier in the PostgreSQL wire protocol.
type MsgType byte

const (
	// Frontend messages (client → server).
	MsgSimpleQuery MsgType = 'Q'
	MsgParse       MsgType = 'P'
	MsgBind        MsgType = 'B'
	MsgExecute     MsgType = 'E' // same byte as ErrorResponse on backend
	MsgSync        MsgType = 'S'
	MsgTerminate   MsgType = 'X'

	// Backend messages (server → client).
	MsgCommandComplete MsgType = 'C'
	MsgErrorResponse   MsgType = 'E'
	MsgReadyForQuery   MsgType = 'Z'
	MsgRowDescription  MsgType = 'T'
	MsgDataRow         MsgType = 'D'
	MsgParseComplete   MsgType = '1'
	MsgBindComplete    MsgType = '2'
	MsgNoData          MsgType = 'n'
)

// Direction distinguishes frontend vs backend messages (needed because 'E' is overloaded).
type Direction int

const (
	Frontend Direction = iota // client → server
	Backend                   // server → client
)

// Message represents a parsed wire protocol message.
type Message struct {
	Type    MsgType
	Payload []byte // raw payload (after length)
}

// SimpleQuery extracts the SQL from a 'Q' message.
type SimpleQuery struct {
	SQL string
}

// ParseMsg extracts fields from a 'P' message.
type ParseMsg struct {
	StatementName string
	Query         string
}

// BindMsg extracts fields from a 'B' message.
type BindMsg struct {
	Portal        string
	StatementName string
	Params        [][]byte // nil entry = NULL
}

// CommandCompleteMsg extracts fields from a 'C' message.
type CommandCompleteMsg struct {
	Tag          string // e.g., "SELECT 5"
	RowsAffected int64
}

// ErrorResponseMsg extracts fields from an 'E' message.
type ErrorResponseMsg struct {
	Severity string
	Code     string
	Message  string
}

// ReadyForQueryMsg extracts transaction status.
type ReadyForQueryMsg struct {
	TxStatus byte // 'I', 'T', 'E'
}

// maxMessageLen is a sanity limit to avoid allocating huge buffers from
// corrupt or non-protocol data. PostgreSQL messages are typically small;
// 64 MB is very generous.
const maxMessageLen = 64 * 1024 * 1024

// Framer accumulates bytes and yields complete PostgreSQL messages.
type Framer struct {
	buf    []byte
	synced bool // true once we've seen a valid message type byte
}

// NewFramer creates a new Framer.
func NewFramer() *Framer { return &Framer{} }

// Append adds data to the internal buffer.
func (f *Framer) Append(data []byte) {
	f.buf = append(f.buf, data...)
}

// isKnownType returns true if b is a recognised PG message type byte.
func isKnownType(b byte) bool {
	switch MsgType(b) {
	case 'Q', 'P', 'B', 'E', 'S', 'X', // frontend
		'C', 'Z', 'T', 'D', '1', '2', 'n', // backend
		'R', 'K', 'N', 'A', 'H', 'I', 'W', 'G', 'V', 'v', // additional backend
		'F', 'c', 'd', 'f', 'p': // additional frontend
		return true
	}
	return false
}

// Next returns the next complete message, or nil if not enough data.
// It consumes the message bytes from the buffer.
// Non-protocol data (e.g. startup messages) is silently skipped.
func (f *Framer) Next() *Message {
	for {
		if len(f.buf) < 5 {
			return nil
		}

		// Skip bytes until we see a known message type. This handles
		// startup packets, SSL negotiation, and other non-standard
		// prefix data that occurs before normal protocol messages.
		if !f.synced {
			idx := 0
			for idx < len(f.buf) && !isKnownType(f.buf[idx]) {
				idx++
			}
			if idx > 0 {
				f.buf = f.buf[idx:]
			}
			if len(f.buf) < 5 {
				return nil
			}
			f.synced = true
		}

		length := binary.BigEndian.Uint32(f.buf[1:5])
		if length < 4 || int(length) > maxMessageLen {
			// Bad length — skip this byte and try re-syncing.
			f.buf = f.buf[1:]
			f.synced = false
			continue
		}

		total := 1 + int(length)
		if len(f.buf) < total {
			return nil
		}

		payloadLen := int(length) - 4
		payload := make([]byte, payloadLen)
		copy(payload, f.buf[5:total])
		m := &Message{
			Type:    MsgType(f.buf[0]),
			Payload: payload,
		}
		f.buf = f.buf[total:]
		return m
	}
}

// readCString reads a null-terminated string from p starting at offset.
// Returns the string and the offset just past the terminating null.
func readCString(p []byte, off int) (string, int, error) {
	for i := off; i < len(p); i++ {
		if p[i] == 0 {
			return string(p[off:i]), i + 1, nil
		}
	}
	return "", 0, errors.New("missing null terminator")
}

// ParseSimpleQuery parses a 'Q' message payload into a SimpleQuery.
func ParseSimpleQuery(m *Message) (*SimpleQuery, error) {
	if m.Type != MsgSimpleQuery {
		return nil, fmt.Errorf("expected message type 'Q', got %q", m.Type)
	}
	sql, _, err := readCString(m.Payload, 0)
	if err != nil {
		return nil, fmt.Errorf("parsing SimpleQuery: %w", err)
	}
	return &SimpleQuery{SQL: sql}, nil
}

// ParseParse parses a 'P' message payload into a ParseMsg.
func ParseParse(m *Message) (*ParseMsg, error) {
	if m.Type != MsgParse {
		return nil, fmt.Errorf("expected message type 'P', got %q", m.Type)
	}
	name, off, err := readCString(m.Payload, 0)
	if err != nil {
		return nil, fmt.Errorf("parsing Parse statement name: %w", err)
	}
	query, _, err := readCString(m.Payload, off)
	if err != nil {
		return nil, fmt.Errorf("parsing Parse query: %w", err)
	}
	return &ParseMsg{StatementName: name, Query: query}, nil
}

// ParseBind parses a 'B' message payload into a BindMsg.
func ParseBind(m *Message) (*BindMsg, error) {
	if m.Type != MsgBind {
		return nil, fmt.Errorf("expected message type 'B', got %q", m.Type)
	}
	p := m.Payload
	portal, off, err := readCString(p, 0)
	if err != nil {
		return nil, fmt.Errorf("parsing Bind portal: %w", err)
	}
	stmt, off, err := readCString(p, off)
	if err != nil {
		return nil, fmt.Errorf("parsing Bind statement: %w", err)
	}
	if off+2 > len(p) {
		return nil, errors.New("parsing Bind: not enough data for format codes count")
	}
	numFmtCodes := int(binary.BigEndian.Uint16(p[off : off+2]))
	off += 2
	off += numFmtCodes * 2
	if off+2 > len(p) {
		return nil, errors.New("parsing Bind: not enough data for param count")
	}
	numParams := int(binary.BigEndian.Uint16(p[off : off+2]))
	off += 2
	params := make([][]byte, numParams)
	for i := 0; i < numParams; i++ {
		if off+4 > len(p) {
			return nil, fmt.Errorf("parsing Bind param %d: not enough data for length", i)
		}
		paramLen := int32(binary.BigEndian.Uint32(p[off : off+4]))
		off += 4
		if paramLen == -1 {
			params[i] = nil
			continue
		}
		if off+int(paramLen) > len(p) {
			return nil, fmt.Errorf("parsing Bind param %d: not enough data", i)
		}
		val := make([]byte, paramLen)
		copy(val, p[off:off+int(paramLen)])
		params[i] = val
		off += int(paramLen)
	}
	return &BindMsg{Portal: portal, StatementName: stmt, Params: params}, nil
}

// ParseCommandComplete parses a 'C' message payload into a CommandCompleteMsg.
func ParseCommandComplete(m *Message) (*CommandCompleteMsg, error) {
	if m.Type != MsgCommandComplete {
		return nil, fmt.Errorf("expected message type 'C', got %q", m.Type)
	}
	tag, _, err := readCString(m.Payload, 0)
	if err != nil {
		return nil, fmt.Errorf("parsing CommandComplete: %w", err)
	}
	var rows int64
	parts := strings.Fields(tag)
	if len(parts) >= 2 {
		last := parts[len(parts)-1]
		if n, err := strconv.ParseInt(last, 10, 64); err == nil {
			rows = n
		}
	}
	return &CommandCompleteMsg{Tag: tag, RowsAffected: rows}, nil
}

// ParseErrorResponse parses an 'E' message payload into an ErrorResponseMsg.
func ParseErrorResponse(m *Message) (*ErrorResponseMsg, error) {
	if m.Type != MsgErrorResponse {
		return nil, fmt.Errorf("expected message type 'E', got %q", m.Type)
	}
	var resp ErrorResponseMsg
	off := 0
	for off < len(m.Payload) {
		fieldType := m.Payload[off]
		off++
		if fieldType == 0 {
			break
		}
		val, next, err := readCString(m.Payload, off)
		if err != nil {
			return nil, fmt.Errorf("parsing ErrorResponse field %q: %w", fieldType, err)
		}
		off = next
		switch fieldType {
		case 'S':
			resp.Severity = val
		case 'C':
			resp.Code = val
		case 'M':
			resp.Message = val
		}
	}
	return &resp, nil
}

// ParseReadyForQuery parses a 'Z' message payload into a ReadyForQueryMsg.
func ParseReadyForQuery(m *Message) (*ReadyForQueryMsg, error) {
	if m.Type != MsgReadyForQuery {
		return nil, fmt.Errorf("expected message type 'Z', got %q", m.Type)
	}
	if len(m.Payload) < 1 {
		return nil, errors.New("parsing ReadyForQuery: empty payload")
	}
	return &ReadyForQueryMsg{TxStatus: m.Payload[0]}, nil
}
