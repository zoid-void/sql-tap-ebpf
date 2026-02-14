package event

import (
	"fmt"
	"time"
)

// QueryEvent represents a captured SQL query with its response metadata.
type QueryEvent struct {
	ID           string
	Op           Op
	Query        string
	Args         []string
	StartTime    time.Time
	Duration     time.Duration
	RowsAffected int64
	Error        string
	TxStatus     byte // 'I'=idle, 'T'=in transaction, 'E'=failed
	TGID         uint32
	PID          uint32
	FD           int32
}

type Op int

const (
	OpQuery    Op = iota // Simple query
	OpExec               // Extended query execution
	OpPrepare            // Prepared statement creation
	OpBegin              // Transaction begin
	OpCommit             // Transaction commit
	OpRollback           // Transaction rollback
)

func (o Op) String() string {
	switch o {
	case OpQuery:
		return "QUERY"
	case OpExec:
		return "EXEC"
	case OpPrepare:
		return "PREPARE"
	case OpBegin:
		return "BEGIN"
	case OpCommit:
		return "COMMIT"
	case OpRollback:
		return "ROLLBACK"
	default:
		return fmt.Sprintf("OP(%d)", int(o))
	}
}
