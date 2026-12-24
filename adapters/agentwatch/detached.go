package agentwatch

import (
	"errors"

	"github.com/agentv-dev/agentv-shield/internal/proctree"
)

// ErrDetached: the request comes from a background job, whose parent is the
// system itself. An agent that detaches a process, or schedules one, looks
// like this; a person in a terminal does not.
var ErrDetached = errors.New("this command runs as a background or scheduled job, so AgentV Shield cannot tell whether an AI agent is behind it; use the AgentV Shield window, or run the command directly in a new terminal window")

// Processes that adopt orphans or start jobs on someone's behalf.
var (
	adopters   = map[string]bool{"systemd": true, "init": true, "launchd": true}            // Linux, macOS; "init" only as PID 1
	launchers  = map[string]bool{"svchost": true, "wmiprvse": true, "taskeng": true}        // Windows: Task Scheduler, WMI
	schedulers = map[string]bool{"cron": true, "crond": true, "anacron": true, "atd": true} // anything below them is a job
	shellNames = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "fish": true, "busybox": true,
		"cmd": true, "powershell": true, "pwsh": true, "wscript": true, "cscript": true, "mshta": true, "rundll32": true,
		"agentv": true, "env": true, "setsid": true, "nohup": true, "timeout": true, "script": true, "xargs": true}
)

// detached reports whether procs, a process followed by its ancestors, is a
// background job: the caller itself, or a shell or script, directly below the
// system.
// Terminals, SSH and tmux sit in between when a person is typing.
func detached(procs []proctree.Proc) bool {
	for i, p := range procs {
		n := base(p.Name)
		if schedulers[n] {
			return true
		}
		if i == 0 || (!launchers[n] && (!adopters[n] || (n == "init" && p.PID != 1))) {
			continue
		}
		below := procs[i-1]
		b := base(below.Name)
		if i == 1 || shellNames[b] {
			return true
		}
		// Some terminals are Python programs: those give the caller a terminal.
		return (interpreters[b] || b == "perl" || b == "ruby") && procs[0].TTY == 0
	}
	return false
}

// agentEnv names the agent whose marker a process inherited. Agents set
// these for the commands they run, and they survive detaching.
func agentEnv(env map[string]string) string {
	switch {
	case env["CLAUDECODE"] != "":
		return "claude-code"
	case env["GEMINI_CLI"] != "":
		return "gemini-cli"
	case env["AI_AGENT"] != "":
		return "an agent"
	}
	return ""
}

var envMarks = []string{"CLAUDECODE", "GEMINI_CLI", "AI_AGENT"}

func markedBy(p proctree.Proc) string { return agentEnv(proctree.Env(p.PID, envMarks...)) }
