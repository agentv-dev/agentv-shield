package agentwatch

import (
	"errors"
	"os"
	"testing"

	"github.com/agentv-dev/agentv-shield/internal/proctree"
)

func TestAgentAbove(t *testing.T) {
	same := func(p proctree.Proc) proctree.Proc { return p }
	ps := []proctree.Proc{
		{PID: 10, PPID: 1, Name: "explorer.exe"},
		{PID: 20, PPID: 10, Name: "powershell.exe"},
		{PID: 21, PPID: 20, Name: "agentv.exe", Cmdline: `agentv rules mode x watch`},
		{PID: 30, PPID: 20, Name: "claude.exe", Exe: `C:\Users\a\.local\bin\claude.exe`},
		{PID: 31, PPID: 30, Name: "bash.exe"},
		{PID: 32, PPID: 31, Name: "agentv.exe", Cmdline: `agentv rules mode x watch`},
		{PID: 40, PPID: 20, Name: "agentv.exe", Cmdline: `"C:\Program Files\AgentV\agentv.exe" run -- my-agent`},
		{PID: 41, PPID: 40, Name: "my-agent.exe"},
		{PID: 42, PPID: 41, Name: "agentv.exe"},
		{PID: 50, PPID: 51, Name: "a.exe"}, // parents in a loop (reused PIDs)
		{PID: 51, PPID: 50, Name: "b.exe"},
	}
	for pid, want := range map[uint32]string{21: "", 30: "claude-code", 32: "claude-code", 42: "started by agentv run", 50: ""} {
		got, err := agentAbove(pid, ps, same, nil)
		if err != nil || got != want {
			t.Errorf("pid %d: got %q, %v; want %q", pid, got, err, want)
		}
	}
	if _, err := agentAbove(999, ps, same, nil); err == nil {
		t.Error("a process that is gone was accepted")
	}

	// An agent hiding behind many nested shells is refused, not missed.
	deep := []proctree.Proc{{PID: 100, PPID: 1, Name: "claude"}}
	for i := uint32(1); i <= 40; i++ {
		deep = append(deep, proctree.Proc{PID: 100 + i, PPID: 99 + i, Name: "sh"})
	}
	if a, err := agentAbove(140, deep, same, nil); err == nil && a == "" {
		t.Error("deep nesting hid the agent")
	}
	if _, err := AgentAbove(uint32(os.Getpid())); err != nil {
		t.Logf("this system cannot list processes: %v", err)
	}
}

// When the process in between has exited, the agent is out of sight: that is
// not the same as "the user did it".
func TestAgentAboveCutChain(t *testing.T) {
	t.Setenv("SystemRoot", "/win")
	same := func(p proctree.Proc) proctree.Proc { return p }
	ps := []proctree.Proc{
		{PID: 10, PPID: 1, Name: "explorer.exe", Exe: "/win/explorer.exe", Born: 100},
		{PID: 11, PPID: 10, Name: "powershell.exe", Born: 200},
		{PID: 12, PPID: 11, Name: "agentv.exe", Born: 300}, // the user's terminal
		{PID: 20, PPID: 10, Name: "claude.exe", Born: 200},
		{PID: 22, PPID: 21, Name: "bash.exe", Born: 400}, // 21, a Git Bash helper, is gone
		{PID: 23, PPID: 22, Name: "agentv.exe", Born: 500},
		{PID: 30, PPID: 11, Name: "agentv.exe", Born: 150}, // parent PID reused by a newer process
		{PID: 40, PPID: 2, Name: "explorer.exe", Exe: "/tmp/explorer.exe", Born: 600},
		{PID: 41, PPID: 40, Name: "agentv.exe", Born: 700}, // a fake desktop shell
		{PID: 50, PPID: 3, Name: "services.exe", Born: 50}, // not readable: a system process
		{PID: 51, PPID: 50, Name: "agentv.exe", Born: 700},
	}
	for pid, orphan := range map[uint32]bool{12: false, 51: false, 23: true, 30: true, 41: true} {
		a, err := agentAbove(pid, ps, same, windowsRoot)
		if a != "" || errors.Is(err, ErrOrphan) != orphan {
			t.Errorf("pid %d: %q, %v; want orphan=%v", pid, a, err, orphan)
		}
	}
}
