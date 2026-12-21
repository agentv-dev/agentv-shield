package store

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/agentv-dev/agentv-shield/event"
)

func testKey() []byte { return bytes.Repeat([]byte{7}, 32) }

func mkEvent(target string, sev event.Severity) *event.Event {
	return &event.Event{SchemaVersion: 1, ID: event.NewID(), Timestamp: time.Now(), Agent: event.Agent{Name: "claude-code"}, SessionID: "s1",
		ActionType: event.Exec, Tool: "Bash", Target: target, Severity: sev, Decision: event.AutoAllowed, Details: map[string]any{"command": target}}
}

func TestRoundTripAndVerify(t *testing.T) {
	p := filepath.Join(t.TempDir(), "e.db")
	s, err := Open(p, testKey())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for i := 0; i < 10; i++ {
		s.Enqueue(mkEvent("npm test", event.Log))
	}
	s.Enqueue(mkEvent("rm -rf ~", event.Warn))
	s.Flush()
	all, err := s.List(Filter{Limit: 100})
	if err != nil || len(all) != 11 {
		t.Fatalf("list: %v, %d", err, len(all))
	}
	if all[0].Target != "rm -rf ~" || all[0].Details["command"] != "rm -rf ~" {
		t.Fatalf("decrypt mismatch: %+v", all[0])
	}
	warn, _ := s.List(Filter{MinSeverity: event.Warn})
	if len(warn) != 1 {
		t.Fatalf("severity filter: %d", len(warn))
	}
	if v, _ := s.Verify(); !v.OK || v.Rows != 11 {
		t.Fatalf("verify: %+v", v)
	}
	st, _ := s.Stats(time.Now().Add(-time.Hour))
	if st.Total != 11 || st.BySev["warn"] != 1 {
		t.Fatalf("stats: %+v", st)
	}
}

func TestTamperDetected(t *testing.T) {
	cases := map[string]string{
		"edit":   `UPDATE events SET severity='log' WHERE seq=3`,
		"delete": `DELETE FROM events WHERE seq=2`,
		"swap":   `UPDATE events SET sealed=(SELECT sealed FROM events WHERE seq=1) WHERE seq=4`,
	}
	for name, sql := range cases {
		t.Run(name, func(t *testing.T) {
			s, err := Open(filepath.Join(t.TempDir(), "e.db"), testKey())
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			for i := 0; i < 5; i++ {
				s.Enqueue(mkEvent("cmd", event.Warn))
			}
			s.Flush()
			if _, err := s.db.Exec(sql); err != nil {
				t.Fatal(err)
			}
			v, _ := s.Verify()
			if v.OK {
				t.Fatalf("tampering (%s) not detected", name)
			}
			t.Logf("%s detected: %s", name, v.Reason)
		})
	}
}

func TestContentEncryptedOnDisk(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "e.db")
	s, err := Open(p, testKey())
	if err != nil {
		t.Fatal(err)
	}
	marker := "UNIQUE-PLAINTEXT-MARKER-91f3"
	s.Enqueue(mkEvent("cat "+marker, event.Log))
	s.Flush()
	s.Close()
	for _, f := range []string{p, p + "-wal"} {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		if bytes.Contains(b, []byte(marker)) {
			t.Fatalf("plaintext content found in %s", f)
		}
	}
	// wrong key cannot decrypt
	s2, err := Open(p, bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	evs, _ := s2.List(Filter{})
	if len(evs) != 1 || evs[0].Target == "cat "+marker {
		t.Fatal("decrypted with the wrong key")
	}
}

func TestDetailStringsCapped(t *testing.T) {
	s, _ := Open(filepath.Join(t.TempDir(), "e.db"), testKey())
	defer s.Close()
	e := mkEvent("write", event.Log)
	e.Details["text"] = string(bytes.Repeat([]byte("a"), 10000))
	s.Enqueue(e)
	s.Flush()
	evs, _ := s.List(Filter{})
	if n := len(evs[0].Details["text"].(string)); n > MaxDetailString+64 {
		t.Fatalf("detail not capped: %d", n)
	}
}

func TestPruneKeepsChainVerifiable(t *testing.T) {
	s := openTest(t)
	old := time.Now().Add(-100 * 24 * time.Hour)
	for i := 0; i < 5; i++ {
		e := testEvent()
		e.Timestamp = old
		s.Enqueue(e)
	}
	for i := 0; i < 3; i++ {
		s.Enqueue(testEvent())
	}
	s.Flush()
	n, err := s.Prune(time.Now().Add(-90 * 24 * time.Hour))
	if err != nil || n != 5 {
		t.Fatalf("pruned %d, %v", n, err)
	}
	if r, err := s.Verify(); err != nil || !r.OK || r.Rows != 3 {
		t.Fatalf("verify after prune: %+v %v", r, err)
	}
	s.Enqueue(testEvent())
	s.Flush()
	if r, _ := s.Verify(); !r.OK || r.Rows != 4 {
		t.Fatalf("verify after new writes: %+v", r)
	}
	// Pruning everything still leaves a verifiable (empty) chain that new rows extend.
	if _, err := s.Prune(time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	s.Enqueue(testEvent())
	s.Flush()
	if r, _ := s.Verify(); !r.OK || r.Rows != 1 {
		t.Fatalf("verify after full prune: %+v", r)
	}
}

func TestEnqueueAfterCloseDoesNotPanic(t *testing.T) {
	s := openTest(t)
	s.Close()
	if s.Enqueue(testEvent()) {
		t.Fatal("enqueue after close accepted")
	}
	s.Flush() // must not block or panic
}

func openTest(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "e.db"), testKey())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func testEvent() *event.Event { return mkEvent("npm test", event.Log) }
