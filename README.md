# sql-tap-ebpf

An eBPF-based PostgreSQL query interceptor — a reimplementation of [sql-tap](https://github.com/mickamy/sql-tap) that captures SQL traffic **transparently without a proxy**, by attaching to running PostgreSQL processes via eBPF syscall tracepoints.

This is just a 'public' experiment, please do not take it otherwise.

https://ampcode.com/threads/T-019c5c53-e0d6-73ca-923f-8cefa2baa5a2 

## How It Works

```
┌─────────────┐     ┌────────────────────┐     ┌──────────────┐
│  psql/App   │────▶│  PostgreSQL Server  │────▶│  Data Files  │
└─────────────┘     └────────────────────┘     └──────────────┘
                            │
                    eBPF tracepoints
                    (recvfrom/sendto)
                            │
                            ▼
                    ┌────────────────┐
                    │  Ring Buffer   │
                    └───────┬────────┘
                            │
                            ▼
                    ┌────────────────┐
                    │  sql-tap-ebpf  │
                    │  (userspace)   │
                    │                │
                    │ • PG protocol  │
                    │   framing      │
                    │ • Query/Resp   │
                    │   correlation  │
                    │ • Duration     │
                    │   tracking     │
                    └────────────────┘
```

**eBPF layer** (kernel): Hooks `read`/`write`/`recvfrom`/`sendto` syscall tracepoints, captures raw bytes from PostgreSQL backend processes, streams them to userspace via a 16MB ring buffer. Automatically tracks child processes via `sched_process_fork`.

**Userspace** (Go): Reassembles byte streams per-connection using a PostgreSQL wire protocol framer, parses frontend (Q/P/B/E) and backend (C/E/Z) messages, correlates queries with responses, and outputs captured events.

## Features

- **Zero-config**: No proxy, no port changes, no application modifications
- **Attach to running DB**: Just point at the PostgreSQL postmaster PID
- **Query capture**: Simple queries, prepared statements (extended protocol)
- **Metadata**: Duration, rows affected, error messages
- **Transaction tracking**: BEGIN/COMMIT/ROLLBACK classification
- **Auto child tracking**: Follows forked backend processes

## Requirements

- Linux kernel ≥ 5.8 (for BPF ring buffer)
- BTF enabled (`/sys/kernel/btf/vmlinux`)
- Root or `CAP_BPF` + `CAP_PERFMON`
- PostgreSQL with plaintext connections (non-TLS)

## Build

```bash
# Install dependencies
sudo apt install clang llvm libbpf-dev gcc-multilib

# Build
go generate ./internal/capture/
go build -o sql-tap ./cmd/sql-tap/
```

## Usage

```bash
# Find PostgreSQL postmaster PID
PG_PID=$(pgrep -x postgres | head -1)

# Attach and capture queries
sudo ./sql-tap $PG_PID
```

Output:
```
TIME          PID    FD  OP     DURATION  ROWS  QUERY                                  ARGS   ERROR
18:51:14.152  13148  9   QUERY  300µs     1     SELECT 1 AS test_query;
18:51:15.229  13152  9   QUERY  300µs     1     SELECT 'hello world' AS greeting;
18:51:16.307  13157  9   QUERY  1.4ms     1     INSERT INTO test_ebpf (name) ...
18:51:19.544  13169  9   QUERY  300µs     0     SELECT * FROM nonexistent;                    ERROR: ...
```

## Testing

```bash
# Unit tests (no root required)
go test ./...

# eBPF load/attach tests (requires root)
sudo go test ./internal/capture/ -run TestEBPF -v
```

## Limitations

- **TLS not supported**: Only plaintext PostgreSQL connections (ssl=off)
- **PostgreSQL only**: MySQL support not yet implemented
- **No TUI**: Outputs to stdout in tabular format (vs sql-tap's Bubble Tea TUI)
- **No EXPLAIN**: Does not execute EXPLAIN against the database

## Architecture

| Package | Purpose |
|---------|---------|
| `bpf/sqltap.c` | eBPF C programs (syscall tracepoints, ring buffer) |
| `internal/capture` | eBPF loader, event reader, bpf2go generation |
| `internal/pgproto` | PostgreSQL wire protocol framer and message parsers |
| `internal/tracker` | Connection tracking, stream reassembly, query correlation |
| `internal/event` | Query event model |
| `cmd/sql-tap` | CLI entry point |
