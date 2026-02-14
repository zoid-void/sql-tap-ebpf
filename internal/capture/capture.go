package capture

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
)

// SQLEvent mirrors the C struct sql_event (fixed header only; data is variable).
type SQLEvent struct {
	TimestampNS uint64
	TGID        uint32
	PID         uint32
	FD          int32
	Dir         uint8 // 0=read, 1=write
	Len         uint32
	OrigLen     uint32
	Comm        [16]byte
	Data        []byte
}

// Capturer wraps the eBPF objects, tracepoint links, and ring buffer reader.
type Capturer struct {
	objs   sqltapObjects
	links  []link.Link
	reader *ringbuf.Reader
}

// New loads the eBPF programs, seeds the allowed_tgids map with targetPID
// and its existing children, attaches tracepoints, and opens the ring buffer reader.
func New(targetPID uint32) (*Capturer, error) {
	var objs sqltapObjects
	if err := loadSqltapObjects(&objs, nil); err != nil {
		return nil, fmt.Errorf("loading eBPF objects: %w", err)
	}

	// Seed allowed_tgids with the target PID and all existing children.
	val := uint8(1)
	if err := objs.AllowedTgids.Put(targetPID, val); err != nil {
		objs.Close()
		return nil, fmt.Errorf("seeding allowed_tgids: %w", err)
	}
	for _, child := range findChildren(targetPID) {
		_ = objs.AllowedTgids.Put(child, val)
	}

	c := &Capturer{objs: objs}

	attachPoints := []struct {
		group string
		name  string
		prog  *ebpf.Program
	}{
		{"sched", "sched_process_fork", objs.TpFork},
		{"syscalls", "sys_enter_read", objs.TpEnterRead},
		{"syscalls", "sys_exit_read", objs.TpExitRead},
		{"syscalls", "sys_enter_write", objs.TpEnterWrite},
		{"syscalls", "sys_exit_write", objs.TpExitWrite},
		{"syscalls", "sys_enter_recvfrom", objs.TpEnterRecvfrom},
		{"syscalls", "sys_exit_recvfrom", objs.TpExitRecvfrom},
		{"syscalls", "sys_enter_sendto", objs.TpEnterSendto},
		{"syscalls", "sys_exit_sendto", objs.TpExitSendto},
	}

	for _, ap := range attachPoints {
		l, err := link.Tracepoint(ap.group, ap.name, ap.prog, nil)
		if err != nil {
			c.Close()
			return nil, fmt.Errorf("attaching tracepoint %s/%s: %w", ap.group, ap.name, err)
		}
		c.links = append(c.links, l)
	}

	reader, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("creating ringbuf reader: %w", err)
	}
	c.reader = reader

	return c, nil
}

// Read blocks until the next event is available and returns the parsed SQLEvent.
func (c *Capturer) Read() (*SQLEvent, error) {
	record, err := c.reader.Read()
	if err != nil {
		return nil, err
	}
	return parseSQLEvent(record.RawSample), nil
}

// Close releases all resources.
func (c *Capturer) Close() {
	if c.reader != nil {
		c.reader.Close()
	}
	for _, l := range c.links {
		l.Close()
	}
	c.objs.Close()
}

// findChildren returns PIDs of all processes whose parent is targetPID.
func findChildren(targetPID uint32) []uint32 {
	var result []uint32
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.ParseUint(e.Name(), 10, 32)
		if err != nil {
			continue
		}
		stat, err := os.ReadFile(filepath.Join("/proc", e.Name(), "stat"))
		if err != nil {
			continue
		}
		s := string(stat)
		idx := strings.LastIndex(s, ")")
		if idx < 0 || idx+2 >= len(s) {
			continue
		}
		fields := strings.Fields(s[idx+2:])
		if len(fields) < 2 {
			continue
		}
		ppid, err := strconv.ParseUint(fields[1], 10, 32)
		if err != nil {
			continue
		}
		if uint32(ppid) == targetPID {
			result = append(result, uint32(pid))
		}
	}
	return result
}

// parseSQLEvent decodes a raw ring buffer sample into an SQLEvent.
//
// C struct layout (little-endian, x86_64):
//
//	u64 ts_ns     offset  0  size 8
//	u32 tgid      offset  8  size 4
//	u32 pid       offset 12  size 4
//	s32 fd        offset 16  size 4
//	u8  dir       offset 20  size 1
//	u8  _pad[3]   offset 21  size 3
//	u32 len       offset 24  size 4
//	u32 orig_len  offset 28  size 4
//	char comm[16] offset 32  size 16
//	char data[]   offset 48
func parseSQLEvent(data []byte) *SQLEvent {
	const headerSize = 48
	if len(data) < headerSize {
		return nil
	}
	ev := &SQLEvent{
		TimestampNS: binary.LittleEndian.Uint64(data[0:8]),
		TGID:        binary.LittleEndian.Uint32(data[8:12]),
		PID:         binary.LittleEndian.Uint32(data[12:16]),
		FD:          int32(binary.LittleEndian.Uint32(data[16:20])),
		Dir:         data[20],
		Len:         binary.LittleEndian.Uint32(data[24:28]),
		OrigLen:     binary.LittleEndian.Uint32(data[28:32]),
	}
	copy(ev.Comm[:], data[32:48])
	if ev.Len > 0 && len(data) >= headerSize+int(ev.Len) {
		ev.Data = make([]byte, ev.Len)
		copy(ev.Data, data[headerSize:headerSize+int(ev.Len)])
	}
	return ev
}
