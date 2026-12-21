package sensor

import (
	"runtime"
	"testing"
	"time"

	"github.com/agentv-dev/agentv-shield/internal/proctree"
)

func noSelf(string) bool { return false }

func TestTrackerFollowsAgentChildren(t *testing.T) {
	tr := NewTracker([]proctree.Proc{
		{PID: 10, PPID: 1, Name: "explorer.exe"},
		{PID: 20, PPID: 10, Name: "claude.exe", Exe: `C:\Users\dev\.local\bin\claude.exe`},
		{PID: 30, PPID: 20, Name: "bash.exe"},
	}, noSelf)
	if p, ok := tr.Lookup(30); !ok || p.Agent != "claude-code" || p.RootPID != 20 {
		t.Fatalf("child of agent not tracked: %+v %v", p, ok)
	}
	if _, ok := tr.Lookup(10); ok {
		t.Fatal("explorer tracked")
	}
	// A short-lived grandchild started after seeding.
	tr.Started(40, 30, `C:\Windows\System32\cmd.exe`, nil)
	if p, ok := tr.Lookup(40); !ok || p.Agent != "claude-code" {
		t.Fatal("new grandchild not tracked")
	}
	// An agent started by an interpreter, recognised from its command line.
	tr.Started(50, 10, `C:\Program Files\nodejs\node.exe`, func(p proctree.Proc) proctree.Proc {
		p.Cmdline = `node C:\Users\dev\AppData\Roaming\npm\node_modules\@openai\codex\bin\codex.js`
		return p
	})
	if p, ok := tr.Lookup(50); !ok || p.Agent != "codex-cli" {
		t.Fatalf("interpreter agent not recognised: %+v", p)
	}
	tr.Started(60, 10, `C:\Windows\notepad.exe`, nil)
	if _, ok := tr.Lookup(60); ok {
		t.Fatal("unrelated process tracked")
	}
	self := NewTracker([]proctree.Proc{{PID: 20, PPID: 1, Name: "claude.exe"}, {PID: 21, PPID: 20, Name: "agentv.exe", Exe: `C:\as\agentv.exe`}}, func(s string) bool { return s != "" && (len(s) > 0 && (contains(s, "agentv"))) })
	if _, ok := self.Lookup(21); ok {
		t.Fatal("AgentV Shield's own process tracked")
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestInteresting(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("the sensor and its path rules are Windows-only")
	}
	home, data := `C:\Users\dev`, `C:\Users\dev\AppData\Local\AgentVShield`
	for _, p := range []string{`C:\Users\dev\.ssh\id_ed25519`, `C:\Users\dev\.aws\credentials`, `C:\src\app\.env.local`, `D:\certs\server.key`,
		`C:\Users\dev\.npmrc`, `C:\Users\dev\AppData\Local\AgentVShield\events.db`, `C:\Users\dev\AppData\Local\Google\Chrome\User Data\Default\Login Data`} {
		if !Interesting(p, home, data) {
			t.Errorf("missed %s", p)
		}
	}
	for _, p := range []string{`C:\src\app\main.go`, `C:\Users\dev\.gitconfig`, `C:\Windows\System32\kernel32.dll`, `C:\src\app\environment.ts`, `C:\src\keys\readme.md`} {
		if Interesting(p, home, data) {
			t.Errorf("flagged %s", p)
		}
	}
}

func TestDispositionAndDevices(t *testing.T) {
	if w, d := Disposition(1 << 24); w || d {
		t.Fatal("FILE_OPEN is a read")
	}
	if w, _ := Disposition(5 << 24); !w {
		t.Fatal("FILE_OVERWRITE_IF is a write")
	}
	if _, d := Disposition(1<<24 | 1); !d {
		t.Fatal("directory flag")
	}
	m := DevicePaths{`\device\harddiskvolume3`: "C:", `\device\harddiskvolume12`: "D:"}
	if got := m.ToDOS(`\Device\HarddiskVolume3\Users\dev\.env`); got != `C:\Users\dev\.env` {
		t.Fatal(got)
	}
	if got := m.ToDOS(`\Device\HarddiskVolume12\x`); got != `D:\x` {
		t.Fatal(got)
	}
	if got := m.ToDOS(`\Device\HarddiskVolume33\x`); got != `\Device\HarddiskVolume33\x` {
		t.Fatal("prefix matched a longer device name:", got)
	}
}

func TestDedupe(t *testing.T) {
	d := NewDedupe(50 * time.Millisecond)
	if !d.First("a") || d.First("a") {
		t.Fatal("dedupe")
	}
	time.Sleep(60 * time.Millisecond)
	if !d.First("a") {
		t.Fatal("window")
	}
}
