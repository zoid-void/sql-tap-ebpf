package capture

import (
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// TestEBPFLoad verifies that the eBPF programs and maps can be loaded into
// the kernel. This test requires root or CAP_BPF+CAP_PERFMON.
func TestEBPFLoad(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("skipping: requires root")
	}

	var objs sqltapObjects
	if err := loadSqltapObjects(&objs, nil); err != nil {
		t.Fatalf("loading eBPF objects: %v", err)
	}
	defer objs.Close()

	// Verify maps exist.
	if objs.AllowedTgids == nil {
		t.Error("AllowedTgids map is nil")
	}
	if objs.PendingIo == nil {
		t.Error("PendingIo map is nil")
	}
	if objs.Events == nil {
		t.Error("Events map is nil")
	}

	// Verify programs exist.
	if objs.TpFork == nil {
		t.Error("TpFork program is nil")
	}
	if objs.TpEnterRead == nil {
		t.Error("TpEnterRead program is nil")
	}
	if objs.TpExitRead == nil {
		t.Error("TpExitRead program is nil")
	}
	if objs.TpEnterWrite == nil {
		t.Error("TpEnterWrite program is nil")
	}
	if objs.TpExitWrite == nil {
		t.Error("TpExitWrite program is nil")
	}

	// Verify we can seed the allowed_tgids map.
	key := uint32(os.Getpid())
	val := uint8(1)
	if err := objs.AllowedTgids.Put(key, val); err != nil {
		t.Fatalf("putting into AllowedTgids: %v", err)
	}
	var got uint8
	if err := objs.AllowedTgids.Lookup(key, &got); err != nil {
		t.Fatalf("looking up AllowedTgids: %v", err)
	}
	if got != 1 {
		t.Errorf("AllowedTgids[%d] = %d, want 1", key, got)
	}
}

// TestEBPFAttach verifies that tracepoints can be attached.
func TestEBPFAttach(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("skipping: requires root")
	}

	var objs sqltapObjects
	if err := loadSqltapObjects(&objs, nil); err != nil {
		t.Fatalf("loading eBPF objects: %v", err)
	}
	defer objs.Close()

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
			t.Errorf("attaching tracepoint %s/%s: %v", ap.group, ap.name, err)
			continue
		}
		l.Close()
	}
}
