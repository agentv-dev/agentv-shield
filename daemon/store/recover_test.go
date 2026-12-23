package store

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agentv-dev/agentv-shield/event"
)

func put(t *testing.T, s *Store, id, target string) {
	t.Helper()
	s.Enqueue(&event.Event{ID: id, Timestamp: time.Now(), Target: target, Severity: event.Log})
	s.Flush()
	if s.Failed() != 0 {
		t.Fatal("event not written")
	}
}

func TestDamagedDatabaseIsSetAside(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	p := filepath.Join(t.TempDir(), "events.db")
	s, note, err := OpenOrRecover(p, key)
	if err != nil || note != "" {
		t.Fatal(note, err)
	}
	for i := 0; i < 200; i++ {
		s.Enqueue(&event.Event{ID: strings.Repeat("x", 8) + time.Now().Format("150405.000000000") + string(rune('a'+i%26)), Timestamp: time.Now(), Target: strings.Repeat("t", 500), Severity: event.Log})
	}
	s.Close()

	whole, _ := os.ReadFile(p)
	// 1. The header is destroyed.
	_ = os.WriteFile(p, bytes.Repeat([]byte("garbage "), 2000), 0o600)
	s, note, err = OpenOrRecover(p, key)
	if err != nil || !strings.Contains(note, "damaged") {
		t.Fatalf("%q %v", note, err)
	}
	put(t, s, "after", "still recording")
	s.Close()

	// 2. Damage further in, noticed while running and marked.
	time.Sleep(1100 * time.Millisecond) // the kept file is named by the second
	for i := 8192; i < len(whole); i++ {
		whole[i] = 0xff
	}
	_ = os.WriteFile(p, whole, 0o600)
	_ = os.WriteFile(suspect(p), nil, 0o600)
	s, note, err = OpenOrRecover(p, key)
	if err != nil || !strings.Contains(note, "damaged") {
		t.Fatalf("%q %v", note, err)
	}
	put(t, s, "after2", "still recording")
	s.Close()

	// 3. A false alarm keeps the history.
	_ = os.WriteFile(suspect(p), nil, 0o600)
	s, note, err = OpenOrRecover(p, key)
	if err != nil || note != "" {
		t.Fatalf("healthy database replaced: %q %v", note, err)
	}
	s.Close()
	if _, err := os.Stat(suspect(p)); err == nil {
		t.Fatal("mark not removed")
	}
}

func TestClear(t *testing.T) {
	p := filepath.Join(t.TempDir(), "events.db")
	s, err := Open(p, bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, id := range []string{"clear-me-1", "clear-me-2"} {
		put(t, s, id, "x")
	}
	_ = os.WriteFile(p+".damaged-20260101-000000", []byte("old"), 0o600)
	if n, err := s.Clear(); err != nil || n != 2 {
		t.Fatal(n, err)
	}
	if m, _ := filepath.Glob(p + ".damaged-*"); len(m) != 0 {
		t.Fatalf("set-aside history survived: %v", m)
	}
	put(t, s, "kept", "x")
	if r, err := s.Verify(); err != nil || r.Rows != 1 || !r.OK {
		t.Fatalf("%+v %v", r, err)
	}
	for _, f := range []string{p, p + "-wal"} {
		if b, _ := os.ReadFile(f); bytes.Contains(b, []byte("clear-me")) {
			t.Fatalf("deleted events still in %s", filepath.Base(f))
		}
	}
}
