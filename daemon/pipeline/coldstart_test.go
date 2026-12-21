package pipeline

import (
	"testing"

	"github.com/agentv-dev/agentv-shield/event"
	"github.com/agentv-dev/agentv-shield/internal/hrtime"
)

// TestColdStartLatency guards against first-evaluation stalls: after
// Warm(), the first event of every kind must be as fast as later ones.
func TestColdStartLatency(t *testing.T) {
	pl, _ := newPL(t, nil)
	pl.Warm()
	caps := []Capture{
		exec("git status"),
		exec("echo done"),
		{Action: event.FileWrite, Tool: "Edit", Target: "/work/app/.gitignore", Path: "/work/app/.gitignore", Phase: "pre", CWD: "/work/app", Workspace: "/work/app",
			Details: map[string]any{"text": "coverage/", "removed_lines": []any{}, "added_lines": []any{"coverage/"}}},
		{Action: event.FileRead, Tool: "Read", Target: "/work/app/.env", Path: "/work/app/.env", Phase: "pre", CWD: "/work/app", Workspace: "/work/app"},
	}
	for _, c := range caps {
		t0 := hrtime.Now()
		pl.Process(c)
		d := hrtime.Since(t0)
		t.Logf("first %s %s: %s", c.Tool, c.Target, d)
		if d.Milliseconds() >= 5 {
			t.Errorf("first evaluation of %s took %s (cold-start stall)", c.Target, d)
		}
	}
}
