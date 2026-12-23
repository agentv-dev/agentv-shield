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
		got, err := agentAbove(pid, ps, same, nil, nil)
		if err != nil || got != want {
			t.Errorf("pid %d: got %q, %v; want %q", pid, got, err, want)
		}
	}
	if _, err := agentAbove(999, ps, same, nil, nil); err == nil {
		t.Error("a process that is gone was accepted")
	}

	// An agent hiding behind many nested shells is refused, not missed.
	deep := []proctree.Proc{{PID: 100, PPID: 1, Name: "claude"}}
	for i := uint32(1); i <= 40; i++ {
		deep = append(deep, proctree.Proc{PID: 100 + i, PPID: 99 + i, Name: "sh"})
	}
	if a, err := agentAbove(140, deep, same, nil, nil); err == nil && a == "" {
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
		a, err := agentAbove(pid, ps, same, windowsRoot, nil)
		if a != "" || errors.Is(err, ErrOrphan) != orphan {
			t.Errorf("pid %d: %q, %v; want orphan=%v", pid, a, err, orphan)
		}
	}
}

// A process an agent detached, or scheduled, hangs directly below the
// system. A person's shell has a terminal program or SSH in between.
func TestAgentAboveDetached(t *testing.T) {
	same := func(p proctree.Proc) proctree.Proc { return p }
	ps := []proctree.Proc{
		{PID: 1, Name: "systemd"}, {PID: 2, PPID: 1, Name: "systemd"}, // system and user manager
		{PID: 10, PPID: 2, Name: "gnome-terminal-server"}, {PID: 11, PPID: 10, Name: "bash", TTY: 9}, {PID: 12, PPID: 11, Name: "agentv", TTY: 9},
		{PID: 20, PPID: 2, Name: "agentv"}, // setsid agentv …
		{PID: 25, PPID: 2, Name: "own-client"},
		{PID: 30, PPID: 1, Name: "bash"}, {PID: 31, PPID: 30, Name: "agentv"}, // a script left behind
		{PID: 40, PPID: 2, Name: "python3"}, {PID: 41, PPID: 40, Name: "agentv"},
		{PID: 45, PPID: 2, Name: "python3"}, {PID: 46, PPID: 45, Name: "bash", TTY: 8}, {PID: 47, PPID: 46, Name: "agentv", TTY: 8}, // Terminator
		{PID: 50, PPID: 1, Name: "cron"}, {PID: 51, PPID: 50, Name: "cron"}, {PID: 52, PPID: 51, Name: "sh"}, {PID: 53, PPID: 52, Name: "agentv"},
		{PID: 60, PPID: 1, Name: "sshd"}, {PID: 61, PPID: 60, Name: "sshd"}, {PID: 62, PPID: 61, Name: "zsh", TTY: 7}, {PID: 63, PPID: 62, Name: "agentv", TTY: 7},
		{PID: 70, PPID: 1, Name: "tmux: server"}, {PID: 71, PPID: 70, Name: "bash", TTY: 6}, {PID: 72, PPID: 71, Name: "agentv", TTY: 6},
		{PID: 80, PPID: 1, Name: "init"}, {PID: 81, PPID: 80, Name: "bash", TTY: 5}, {PID: 82, PPID: 81, Name: "agentv", TTY: 5}, // WSL
		{PID: 90, PPID: 1, Name: "svchost.exe"}, {PID: 91, PPID: 90, Name: "powershell.exe"}, {PID: 92, PPID: 91, Name: "agentv.exe"}, // Task Scheduler
	}
	for pid, want := range map[uint32]bool{12: false, 20: true, 25: true, 31: true, 41: true, 47: false, 53: true, 63: false, 72: false, 82: false, 92: true} {
		a, err := agentAbove(pid, ps, same, nil, nil)
		if a != "" || errors.Is(err, ErrDetached) != want {
			t.Errorf("pid %d: %q, %v; want detached=%v", pid, a, err, want)
		}
	}
	// In a container the shell itself is process 1.
	if a, err := agentAbove(5, []proctree.Proc{{PID: 1, Name: "bash"}, {PID: 5, PPID: 1, Name: "agentv"}}, same, nil, nil); a != "" || err != nil {
		t.Errorf("container: %q, %v", a, err)
	}
	// An inherited marker names the agent even then.
	mark := func(p proctree.Proc) string {
		if p.PID == 20 {
			return agentEnv(map[string]string{"CLAUDECODE": "1"})
		}
		return ""
	}
	if a, err := agentAbove(20, ps, same, nil, mark); a != "claude-code" || err != nil {
		t.Errorf("marked: %q, %v", a, err)
	}
}
