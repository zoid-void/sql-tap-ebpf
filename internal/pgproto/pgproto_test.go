package pgproto

import (
	"encoding/binary"
	"testing"
)

func buildMessage(typ byte, payload []byte) []byte {
	msg := make([]byte, 1+4+len(payload))
	msg[0] = typ
	binary.BigEndian.PutUint32(msg[1:5], uint32(4+len(payload)))
	copy(msg[5:], payload)
	return msg
}

func TestFramerByteByByte(t *testing.T) {
	payload := append([]byte("SELECT 1"), 0)
	wire := buildMessage('Q', payload)

	f := NewFramer()
	for i := 0; i < len(wire)-1; i++ {
		f.Append(wire[i : i+1])
		if m := f.Next(); m != nil {
			t.Fatalf("got message before all bytes fed (byte %d)", i)
		}
	}
	f.Append(wire[len(wire)-1:])
	m := f.Next()
	if m == nil {
		t.Fatal("expected message, got nil")
	}
	if m.Type != MsgSimpleQuery {
		t.Fatalf("type = %q, want 'Q'", m.Type)
	}
}

func TestFramerTwoMessages(t *testing.T) {
	msg1 := buildMessage('Q', append([]byte("SELECT 1"), 0))
	msg2 := buildMessage('Q', append([]byte("SELECT 2"), 0))
	combined := append(msg1, msg2...)

	f := NewFramer()
	f.Append(combined)

	m1 := f.Next()
	if m1 == nil {
		t.Fatal("expected first message, got nil")
	}
	q1, err := ParseSimpleQuery(m1)
	if err != nil {
		t.Fatal(err)
	}
	if q1.SQL != "SELECT 1" {
		t.Fatalf("SQL = %q, want %q", q1.SQL, "SELECT 1")
	}

	m2 := f.Next()
	if m2 == nil {
		t.Fatal("expected second message, got nil")
	}
	q2, err := ParseSimpleQuery(m2)
	if err != nil {
		t.Fatal(err)
	}
	if q2.SQL != "SELECT 2" {
		t.Fatalf("SQL = %q, want %q", q2.SQL, "SELECT 2")
	}

	if m := f.Next(); m != nil {
		t.Fatal("expected nil after two messages")
	}
}

func TestFramerPartialMessage(t *testing.T) {
	wire := buildMessage('Q', append([]byte("SELECT 1"), 0))
	split := 6

	f := NewFramer()
	f.Append(wire[:split])
	if m := f.Next(); m != nil {
		t.Fatal("expected nil for partial message")
	}
	f.Append(wire[split:])
	m := f.Next()
	if m == nil {
		t.Fatal("expected message after feeding rest")
	}
	if m.Type != MsgSimpleQuery {
		t.Fatalf("type = %q, want 'Q'", m.Type)
	}
}

func TestParseSimpleQuery(t *testing.T) {
	payload := append([]byte("SELECT 1"), 0)
	m := &Message{Type: MsgSimpleQuery, Payload: payload}
	q, err := ParseSimpleQuery(m)
	if err != nil {
		t.Fatal(err)
	}
	if q.SQL != "SELECT 1" {
		t.Fatalf("SQL = %q, want %q", q.SQL, "SELECT 1")
	}
}

func TestParseParse(t *testing.T) {
	var payload []byte
	payload = append(payload, "s1"...)
	payload = append(payload, 0)
	payload = append(payload, "SELECT $1"...)
	payload = append(payload, 0)
	// num_params = 0
	payload = append(payload, 0, 0)

	m := &Message{Type: MsgParse, Payload: payload}
	p, err := ParseParse(m)
	if err != nil {
		t.Fatal(err)
	}
	if p.StatementName != "s1" {
		t.Fatalf("StatementName = %q, want %q", p.StatementName, "s1")
	}
	if p.Query != "SELECT $1" {
		t.Fatalf("Query = %q, want %q", p.Query, "SELECT $1")
	}
}

func TestParseBind(t *testing.T) {
	var payload []byte
	// portal (empty string)
	payload = append(payload, 0)
	// statement name "s1"
	payload = append(payload, "s1"...)
	payload = append(payload, 0)
	// num format codes = 0
	payload = append(payload, 0, 0)
	// num params = 2
	payload = append(payload, 0, 2)
	// param 0: "hello" (len=5)
	lenBuf := make([]byte, 4)
	binary.BigEndian.PutUint32(lenBuf, 5)
	payload = append(payload, lenBuf...)
	payload = append(payload, "hello"...)
	// param 1: NULL (len=-1)
	binary.BigEndian.PutUint32(lenBuf, uint32(0xFFFFFFFF)) // -1 as uint32
	payload = append(payload, lenBuf...)
	// num result format codes = 0
	payload = append(payload, 0, 0)

	m := &Message{Type: MsgBind, Payload: payload}
	b, err := ParseBind(m)
	if err != nil {
		t.Fatal(err)
	}
	if b.Portal != "" {
		t.Fatalf("Portal = %q, want %q", b.Portal, "")
	}
	if b.StatementName != "s1" {
		t.Fatalf("StatementName = %q, want %q", b.StatementName, "s1")
	}
	if len(b.Params) != 2 {
		t.Fatalf("len(Params) = %d, want 2", len(b.Params))
	}
	if string(b.Params[0]) != "hello" {
		t.Fatalf("Params[0] = %q, want %q", b.Params[0], "hello")
	}
	if b.Params[1] != nil {
		t.Fatalf("Params[1] = %v, want nil", b.Params[1])
	}
}

func TestParseCommandComplete(t *testing.T) {
	tests := []struct {
		tag  string
		rows int64
	}{
		{"SELECT 5", 5},
		{"INSERT 0 3", 3},
		{"UPDATE 10", 10},
		{"DELETE 0", 0},
		{"COPY 42", 42},
		{"BEGIN", 0},
	}
	for _, tt := range tests {
		t.Run(tt.tag, func(t *testing.T) {
			payload := append([]byte(tt.tag), 0)
			m := &Message{Type: MsgCommandComplete, Payload: payload}
			c, err := ParseCommandComplete(m)
			if err != nil {
				t.Fatal(err)
			}
			if c.Tag != tt.tag {
				t.Fatalf("Tag = %q, want %q", c.Tag, tt.tag)
			}
			if c.RowsAffected != tt.rows {
				t.Fatalf("RowsAffected = %d, want %d", c.RowsAffected, tt.rows)
			}
		})
	}
}

func TestParseErrorResponse(t *testing.T) {
	var payload []byte
	payload = append(payload, 'S')
	payload = append(payload, "ERROR"...)
	payload = append(payload, 0)
	payload = append(payload, 'C')
	payload = append(payload, "42P01"...)
	payload = append(payload, 0)
	payload = append(payload, 'M')
	payload = append(payload, "relation does not exist"...)
	payload = append(payload, 0)
	payload = append(payload, 0) // terminator

	m := &Message{Type: MsgErrorResponse, Payload: payload}
	e, err := ParseErrorResponse(m)
	if err != nil {
		t.Fatal(err)
	}
	if e.Severity != "ERROR" {
		t.Fatalf("Severity = %q, want %q", e.Severity, "ERROR")
	}
	if e.Code != "42P01" {
		t.Fatalf("Code = %q, want %q", e.Code, "42P01")
	}
	if e.Message != "relation does not exist" {
		t.Fatalf("Message = %q, want %q", e.Message, "relation does not exist")
	}
}

func TestParseReadyForQuery(t *testing.T) {
	for _, status := range []byte{'I', 'T', 'E'} {
		t.Run(string(status), func(t *testing.T) {
			m := &Message{Type: MsgReadyForQuery, Payload: []byte{status}}
			r, err := ParseReadyForQuery(m)
			if err != nil {
				t.Fatal(err)
			}
			if r.TxStatus != status {
				t.Fatalf("TxStatus = %q, want %q", r.TxStatus, status)
			}
		})
	}
}
