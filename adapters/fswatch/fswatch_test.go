package fswatch

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestReportsChangesToWatchedPlaces(t *testing.T) {
	home := t.TempDir()
	data := filepath.Join(home, "data")
	for _, d := range []string{".ssh", "data"} {
		if err := os.MkdirAll(filepath.Join(home, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	var mu sync.Mutex
	var got []Change
	w := &Watcher{Targets: DefaultTargets(home, data), OnChange: func(c Change) {
		mu.Lock()
		got = append(got, c)
		mu.Unlock()
	}, Ignore: func(p string) bool { return filepath.Base(p) == "events.db" }}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = w.Run(ctx) }()
	time.Sleep(200 * time.Millisecond)
	write := func(p string) { _ = os.WriteFile(p, []byte("x"), 0o600) }
	write(filepath.Join(home, ".ssh", "authorized_keys")) // credentials
	write(filepath.Join(home, ".bashrc"))                 // startup file in home
	write(filepath.Join(home, "notes.txt"))               // not watched
	write(filepath.Join(data, "events.db"))               // ignored (our own)
	write(filepath.Join(data, "config.yaml"))             // self-protection
	time.Sleep(500 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	kinds := map[string]string{}
	for _, c := range got {
		kinds[filepath.Base(c.Path)] = c.Kind
	}
	if kinds["authorized_keys"] != "credentials" || kinds[".bashrc"] != "startup" || kinds["config.yaml"] != "agentv" {
		t.Fatalf("missing changes: %v", kinds)
	}
	if _, ok := kinds["notes.txt"]; ok {
		t.Fatal("unwatched file reported")
	}
	if _, ok := kinds["events.db"]; ok {
		t.Fatal("ignored file reported")
	}
}
