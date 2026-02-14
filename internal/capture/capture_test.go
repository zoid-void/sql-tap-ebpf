package capture

import (
	"encoding/binary"
	"testing"
)

func TestParseSQLEvent(t *testing.T) {
	// Build a raw ring buffer sample matching the C struct layout.
	const headerSize = 48
	payload := []byte("SELECT 1")
	buf := make([]byte, headerSize+len(payload))

	// ts_ns (offset 0, 8 bytes)
	binary.LittleEndian.PutUint64(buf[0:8], 123456789)
	// tgid (offset 8, 4 bytes)
	binary.LittleEndian.PutUint32(buf[8:12], 1234)
	// pid (offset 12, 4 bytes)
	binary.LittleEndian.PutUint32(buf[12:16], 5678)
	// fd (offset 16, 4 bytes)
	binary.LittleEndian.PutUint32(buf[16:20], 7)
	// dir (offset 20, 1 byte)
	buf[20] = 1
	// _pad (21-23)
	// len (offset 24, 4 bytes)
	binary.LittleEndian.PutUint32(buf[24:28], uint32(len(payload)))
	// orig_len (offset 28, 4 bytes)
	binary.LittleEndian.PutUint32(buf[28:32], uint32(len(payload)))
	// comm (offset 32, 16 bytes)
	copy(buf[32:48], "postgres")
	// data (offset 48)
	copy(buf[48:], payload)

	ev := parseSQLEvent(buf)
	if ev == nil {
		t.Fatal("parseSQLEvent returned nil")
	}
	if ev.TimestampNS != 123456789 {
		t.Errorf("TimestampNS = %d, want 123456789", ev.TimestampNS)
	}
	if ev.TGID != 1234 {
		t.Errorf("TGID = %d, want 1234", ev.TGID)
	}
	if ev.PID != 5678 {
		t.Errorf("PID = %d, want 5678", ev.PID)
	}
	if ev.FD != 7 {
		t.Errorf("FD = %d, want 7", ev.FD)
	}
	if ev.Dir != 1 {
		t.Errorf("Dir = %d, want 1", ev.Dir)
	}
	if ev.Len != uint32(len(payload)) {
		t.Errorf("Len = %d, want %d", ev.Len, len(payload))
	}
	if string(ev.Data) != "SELECT 1" {
		t.Errorf("Data = %q, want %q", ev.Data, "SELECT 1")
	}
}

func TestParseSQLEventTooShort(t *testing.T) {
	ev := parseSQLEvent(make([]byte, 10))
	if ev != nil {
		t.Error("expected nil for short data")
	}
}

func TestParseSQLEventNoData(t *testing.T) {
	const headerSize = 48
	buf := make([]byte, headerSize)
	binary.LittleEndian.PutUint64(buf[0:8], 100)
	binary.LittleEndian.PutUint32(buf[8:12], 1)
	binary.LittleEndian.PutUint32(buf[12:16], 2)
	binary.LittleEndian.PutUint32(buf[16:20], 3)
	buf[20] = 0
	// len = 0
	binary.LittleEndian.PutUint32(buf[24:28], 0)
	binary.LittleEndian.PutUint32(buf[28:32], 0)

	ev := parseSQLEvent(buf)
	if ev == nil {
		t.Fatal("parseSQLEvent returned nil")
	}
	if ev.Data != nil {
		t.Errorf("expected nil Data, got %v", ev.Data)
	}
}
