// Package audit writes an append-only JSONL log of every policy decision. The
// Record type deliberately has no field capable of carrying a secret value or a
// full proxy token: the no-secrets-in-logs rule is enforced by the type, not by
// caller discipline.
package audit

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"
)

// Decision is the logged outcome of an operation.
type Decision string

const (
	Allow Decision = "allow"
	Deny  Decision = "deny"
)

// Record is one audit entry. Every field is non-secret by construction: it
// identifies who (AgentID, ProxyID), what (Kind, Target, Operation), and the
// outcome (Decision, Reason) at a Time — never the credential itself.
type Record struct {
	Time      time.Time `json:"Time"`
	AgentID   string    `json:"AgentID"`
	ProxyID   string    `json:"ProxyID"`
	Kind      string    `json:"Kind"`      // "api" | "ssh"
	Target    string    `json:"Target"`    // host or path
	Operation string    `json:"Operation"` // HTTP method or SSH command
	Decision  Decision  `json:"Decision"`
	Reason    string    `json:"Reason"`
}

// Logger appends records to a file. It is safe for concurrent use.
type Logger struct {
	mu sync.Mutex
	f  *os.File
}

// Open opens (creating if needed) the audit log at path for appending.
func Open(path string) (*Logger, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit: open %s: %w", path, err)
	}
	return &Logger{f: f}, nil
}

// Record appends r as a single JSON line and fsyncs. If Time is zero it is set
// to now so every entry is timestamped.
func (l *Logger) Record(r Record) error {
	if r.Time.IsZero() {
		r.Time = time.Now().UTC()
	}
	line, err := json.Marshal(r)
	if err != nil {
		return fmt.Errorf("audit: marshal: %w", err)
	}
	line = append(line, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()
	if _, err := l.f.Write(line); err != nil {
		return fmt.Errorf("audit: write: %w", err)
	}
	return l.f.Sync()
}

// Close closes the underlying file.
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.Close()
}
