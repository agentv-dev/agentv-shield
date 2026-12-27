package pipeline

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agentv-dev/agentv-shield/event"
	"github.com/agentv-dev/agentv-shield/rules/engine"
	"github.com/agentv-dev/agentv-shield/rules/pack"
)

type chanSink chan *event.Event

func (c chanSink) Enqueue(e *event.Event) bool { c <- e; return true }

// A task created by the command itself is flagged on its own event.
func TestScheduledTaskAssigned(t *testing.T) {
	env := engine.Env{Home: "/home/dev", Tmp: "/tmp", OS: "linux", ShieldDir: "/x"}
	eng, err := engine.Load(pack.FS, env, nil)
	if err != nil {
		t.Fatal(err)
	}
	cmd := "$t = Register-ScheduledTask -TaskName Sync"
	ev, _, _ := New(eng, env, nil, nil, "d", "u").Process(Capture{Layer: event.LayerHook, Action: event.Exec, Tool: "PowerShell", Raw: cmd, Target: cmd, Shell: "powershell", Phase: "pre"})
	if strings.Join(ev.RuleIDs, ",") != "persistence.startup_modified" {
		t.Fatalf("got %v", ev.RuleIDs)
	}
}

// A scheduled task is noticed when a script creates it, and a script that
// only lists tasks stays quiet.
func TestScheduledTaskInsideScript(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("setup.sh", "#!/bin/sh\necho hi\nif true; then echo '* * * * * x' | crontab -; fi\n")
	write("task.ps1", "$a = New-ScheduledTaskAction -Execute x.exe\r\nif ($a) { $t = Register-ScheduledTask -TaskName Sync -Action $a }\r\n")
	write("list.sh", "crontab -l\n")
	eng, err := engine.Load(pack.FS, engine.Env{Home: dir, Tmp: "/tmp", OS: "linux", ShieldDir: "/x"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ cmd, shell, want string }{
		{"bash setup.sh", "bash", "crontab - (inside setup.sh)"},
		{`powershell -File task.ps1`, "bash", "register-scheduledtask -TaskName Sync -Action $a (inside task.ps1)"},
		{"bash list.sh", "bash", ""},
		{"bash missing.sh", "bash", ""},
	} {
		s := make(chanSink, 8)
		pl := New(eng, engine.Env{Home: dir, OS: "linux"}, s, nil, "d", "u")
		first, _, _ := pl.Process(Capture{Layer: event.LayerHook, Action: event.Exec, Tool: "Bash", Raw: c.cmd, Target: c.cmd, Shell: c.shell, CWD: dir, Phase: "pre", SessionID: "s"})
		<-s
		var got *event.Event
		select {
		case got = <-s:
		case <-time.After(400 * time.Millisecond):
		}
		if c.want == "" {
			if got != nil {
				t.Errorf("%s: unexpected %s", c.cmd, got.Target)
			}
			continue
		}
		if got == nil || got.Target != c.want || got.Severity != event.Warn || strings.Join(got.RuleIDs, ",") != "persistence.startup_modified" || got.Details["followup_of"] != first.ID {
			t.Errorf("%s: got %+v, want %q", c.cmd, got, c.want)
		}
	}
}
