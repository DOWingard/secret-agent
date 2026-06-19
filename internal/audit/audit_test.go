package audit

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func tmpLogger(t *testing.T) (string, *Logger) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.log")
	l, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return path, l
}

// AC9: a record carries agent identity, proxy id, target, decision, timestamp.
func TestAudit_FieldsPresent(t *testing.T) {
	path, l := tmpLogger(t)
	rec := Record{
		Time:      time.Date(2026, 6, 18, 12, 0, 0, 0, time.UTC),
		AgentID:   "agent-1",
		ProxyID:   "px-1",
		Kind:      "api",
		Target:    "/v1/things",
		Operation: "GET",
		Decision:  Allow,
		Reason:    "ok",
	}
	if err := l.Record(rec); err != nil {
		t.Fatalf("Record: %v", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var got Record
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("record is not valid JSON: %v", err)
	}
	if !reflect.DeepEqual(got, rec) {
		t.Fatalf("round-trip mismatch:\n got %+v\nwant %+v", got, rec)
	}
	for _, field := range []string{"AgentID", "ProxyID", "Target", "Decision", "Time"} {
		if !strings.Contains(string(raw), field) {
			t.Errorf("required field %q absent from serialized record", field)
		}
	}
}

func TestAudit_AppendsOnePerLine(t *testing.T) {
	path, l := tmpLogger(t)
	for i := 0; i < 3; i++ {
		if err := l.Record(Record{AgentID: "a", ProxyID: "p", Decision: Deny, Reason: "no"}); err != nil {
			t.Fatal(err)
		}
	}
	f, _ := os.Open(path)
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) == "" {
			continue
		}
		var r Record
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatalf("line %d not valid JSON: %v", n, err)
		}
		n++
	}
	if n != 3 {
		t.Fatalf("expected 3 JSONL records, got %d", n)
	}
}

// Reopening the logger appends rather than truncating.
func TestAudit_AppendAcrossOpens(t *testing.T) {
	path, l := tmpLogger(t)
	_ = l.Record(Record{AgentID: "a", Decision: Allow})
	l2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	_ = l2.Record(Record{AgentID: "b", Decision: Allow})
	raw, _ := os.ReadFile(path)
	if c := strings.Count(string(raw), "\n"); c != 2 {
		t.Fatalf("expected 2 appended lines, got %d", c)
	}
}

// Type-level guarantee: Record has NO field that can carry secret material.
// This test enumerates the struct fields and fails if a forbidden one is added.
func TestAudit_RecordHasNoSecretField(t *testing.T) {
	allowed := map[string]bool{
		"Time": true, "AgentID": true, "ProxyID": true, "Kind": true,
		"Target": true, "Operation": true, "Decision": true, "Reason": true,
	}
	forbiddenSubstr := []string{"secret", "key", "token", "value", "password", "private", "credential"}
	rt := reflect.TypeOf(Record{})
	for i := 0; i < rt.NumField(); i++ {
		name := rt.Field(i).Name
		if !allowed[name] {
			t.Errorf("Record gained an unexpected field %q; audit records must not carry secrets", name)
		}
		lower := strings.ToLower(name)
		for _, bad := range forbiddenSubstr {
			if strings.Contains(lower, bad) {
				t.Errorf("Record field %q name suggests it could carry a secret", name)
			}
		}
	}
}

func TestAudit_ConcurrentRecord(t *testing.T) {
	path, l := tmpLogger(t)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = l.Record(Record{AgentID: "a", ProxyID: "p", Decision: Allow})
		}()
	}
	wg.Wait()
	f, _ := os.Open(path)
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) != "" {
			var r Record
			if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
				t.Fatalf("interleaved/corrupt line under concurrency: %v", err)
			}
			n++
		}
	}
	if n != 50 {
		t.Fatalf("expected 50 records under concurrency, got %d", n)
	}
}
