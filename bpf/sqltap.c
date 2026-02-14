//go:build ignore

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define MAX_DATA_SIZE 16384

char LICENSE[] SEC("license") = "GPL";

struct sql_event {
	__u64 ts_ns;
	__u32 tgid;
	__u32 pid;
	__s32 fd;
	__u8  dir;        /* 0=read (inbound), 1=write (outbound) */
	__u8  _pad[3];
	__u32 len;        /* bytes actually copied into data[] */
	__u32 orig_len;   /* actual syscall return value */
	char  comm[16];
	char  data[MAX_DATA_SIZE];
};

struct pending_entry {
	__s32 fd;
	__u64 buf;
	__u64 count;
	__u64 ts_ns;
};

/* Map: allowed TGIDs to trace */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, __u8);
} allowed_tgids SEC(".maps");

/* Map: stash enter-syscall args keyed by pid_tgid */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, __u64);
	__type(value, struct pending_entry);
} pending_io SEC(".maps");

/* Ring buffer for events */
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 16 * 1024 * 1024); /* 16 MB */
} events SEC(".maps");

/* ---- tracepoint context structs ---- */

struct trace_event_sched_process_fork {
	__u64 __do_not_use__;
	char  parent_comm[16];
	__u32 parent_pid;
	char  child_comm[16];
	__u32 child_pid;
};

struct trace_event_sys_enter_rw {
	__u64 __do_not_use__;
	__s32 __syscall_nr;
	__u32 __pad;
	__u64 fd;
	__u64 buf;
	__u64 count;
};

struct trace_event_sys_exit {
	__u64 __do_not_use__;
	__s32 __syscall_nr;
	__u32 __pad;
	__s64 ret;
};

/* ---- helpers ---- */

static __always_inline int handle_enter(__s32 fd, __u64 buf, __u64 count)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tgid = pid_tgid >> 32;

	if (!bpf_map_lookup_elem(&allowed_tgids, &tgid))
		return 0;

	struct pending_entry pe = {
		.fd    = fd,
		.buf   = buf,
		.count = count,
		.ts_ns = bpf_ktime_get_ns(),
	};
	bpf_map_update_elem(&pending_io, &pid_tgid, &pe, BPF_ANY);
	return 0;
}

static __always_inline int handle_exit_with_ret(__u8 dir, __s64 ret)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();

	struct pending_entry *pe = bpf_map_lookup_elem(&pending_io, &pid_tgid);
	if (!pe)
		return 0;

	struct pending_entry local_pe = *pe;
	bpf_map_delete_elem(&pending_io, &pid_tgid);

	if (ret <= 0)
		return 0;

	struct sql_event *ev;
	ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (!ev)
		return 0;

	__u32 tgid = pid_tgid >> 32;
	__u32 pid  = (__u32)pid_tgid;

	ev->ts_ns    = local_pe.ts_ns;
	ev->tgid     = tgid;
	ev->pid      = pid;
	ev->fd       = local_pe.fd;
	ev->dir      = dir;
	ev->_pad[0]  = 0;
	ev->_pad[1]  = 0;
	ev->_pad[2]  = 0;
	ev->orig_len = (__u32)ret;

	__u32 copy_len = (__u32)ret;
	if (copy_len > MAX_DATA_SIZE)
		copy_len = MAX_DATA_SIZE;
	ev->len = copy_len;

	bpf_get_current_comm(ev->comm, sizeof(ev->comm));

	if (copy_len > 0) {
		long err = bpf_probe_read_user(ev->data, copy_len, (void *)local_pe.buf);
		if (err) {
			ev->len = 0;
		}
	}

	bpf_ringbuf_submit(ev, 0);
	return 0;
}

/* ---- tracepoint programs ---- */

SEC("tracepoint/sched/sched_process_fork")
int tp_fork(struct trace_event_sched_process_fork *ctx)
{
	__u32 parent_tgid = ctx->parent_pid;
	__u32 child_tgid  = ctx->child_pid;

	if (!bpf_map_lookup_elem(&allowed_tgids, &parent_tgid))
		return 0;

	__u8 val = 1;
	bpf_map_update_elem(&allowed_tgids, &child_tgid, &val, BPF_ANY);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_read")
int tp_enter_read(struct trace_event_sys_enter_rw *ctx)
{
	return handle_enter((__s32)ctx->fd, ctx->buf, ctx->count);
}

SEC("tracepoint/syscalls/sys_exit_read")
int tp_exit_read(struct trace_event_sys_exit *ctx)
{
	return handle_exit_with_ret(0, ctx->ret);
}

SEC("tracepoint/syscalls/sys_enter_write")
int tp_enter_write(struct trace_event_sys_enter_rw *ctx)
{
	return handle_enter((__s32)ctx->fd, ctx->buf, ctx->count);
}

SEC("tracepoint/syscalls/sys_exit_write")
int tp_exit_write(struct trace_event_sys_exit *ctx)
{
	return handle_exit_with_ret(1, ctx->ret);
}

/* recvfrom/sendto — PostgreSQL uses these for socket I/O.
 * sys_enter_recvfrom args: fd, buf (ubuf), count (size), flags, addr, addr_len
 * sys_enter_sendto   args: fd, buf, count (len), flags, addr, addr_len
 * They share the same first 3 args layout as read/write. */

struct trace_event_sys_enter_sockio {
	__u64 __do_not_use__;
	__s32 __syscall_nr;
	__u32 __pad;
	__u64 fd;
	__u64 buf;
	__u64 count;
	/* flags, addr, addr_len follow but we don't need them */
};

SEC("tracepoint/syscalls/sys_enter_recvfrom")
int tp_enter_recvfrom(struct trace_event_sys_enter_sockio *ctx)
{
	return handle_enter((__s32)ctx->fd, ctx->buf, ctx->count);
}

SEC("tracepoint/syscalls/sys_exit_recvfrom")
int tp_exit_recvfrom(struct trace_event_sys_exit *ctx)
{
	return handle_exit_with_ret(0, ctx->ret);
}

SEC("tracepoint/syscalls/sys_enter_sendto")
int tp_enter_sendto(struct trace_event_sys_enter_sockio *ctx)
{
	return handle_enter((__s32)ctx->fd, ctx->buf, ctx->count);
}

SEC("tracepoint/syscalls/sys_exit_sendto")
int tp_exit_sendto(struct trace_event_sys_exit *ctx)
{
	return handle_exit_with_ret(1, ctx->ret);
}
