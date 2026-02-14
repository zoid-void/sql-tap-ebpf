package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"

	"github.com/cilium/ebpf/ringbuf"
	"github.com/sql-tap-ebpf/internal/capture"
	"github.com/sql-tap-ebpf/internal/tracker"
)

func usage() {
	fmt.Fprintf(os.Stderr, "Usage: sql-tap <pid>\n\n")
	fmt.Fprintf(os.Stderr, "Attach to a running PostgreSQL process and capture SQL queries via eBPF.\n")
	fmt.Fprintf(os.Stderr, "Requires root or CAP_BPF+CAP_PERFMON.\n\n")
	fmt.Fprintf(os.Stderr, "Arguments:\n")
	fmt.Fprintf(os.Stderr, "  pid    PID of the PostgreSQL postmaster process\n")
}

func main() {
	if len(os.Args) != 2 {
		usage()
		os.Exit(1)
	}

	pid, err := strconv.ParseUint(os.Args[1], 10, 32)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: invalid PID %q: %v\n", os.Args[1], err)
		os.Exit(1)
	}

	// Verify the process exists.
	if _, err := os.Stat(fmt.Sprintf("/proc/%d", pid)); err != nil {
		fmt.Fprintf(os.Stderr, "error: process %d not found\n", pid)
		os.Exit(1)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	log.Printf("Attaching to PID %d and its children...", pid)

	cap, err := capture.New(uint32(pid))
	if err != nil {
		log.Fatalf("Failed to start capture: %v", err)
	}
	defer cap.Close()

	t := tracker.New()

	// Print header.
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintf(w, "TIME\tPID\tFD\tOP\tDURATION\tROWS\tQUERY\tARGS\tERROR\n")
	w.Flush()

	log.Println("Listening for SQL queries... (Ctrl+C to stop)")

	go func() {
		<-ctx.Done()
		cap.Close()
	}()

	for {
		ev, err := cap.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return
			}
			log.Printf("Read error: %v", err)
			continue
		}
		if ev == nil || len(ev.Data) == 0 {
			continue
		}

		events := t.Process(ev)
		for _, qe := range events {
			args := ""
			if len(qe.Args) > 0 {
				args = "[" + strings.Join(qe.Args, ", ") + "]"
			}
			errStr := ""
			if qe.Error != "" {
				errStr = qe.Error
			}
			query := qe.Query
			if len(query) > 120 {
				query = query[:117] + "..."
			}
			fmt.Fprintf(w, "%s\t%d\t%d\t%s\t%s\t%d\t%s\t%s\t%s\n",
				qe.StartTime.Format("15:04:05.000"),
				qe.PID,
				qe.FD,
				qe.Op,
				qe.Duration.Round(100*1e3), // round to 100µs
				qe.RowsAffected,
				query,
				args,
				errStr,
			)
			w.Flush()
		}
	}
}
