package agentwatch

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/agentv-dev/agentv-shield/internal/proctree"
)

// AgentAbove names the AI agent that process pid is, or that started it
// (directly or through shells and scripts), or "" when there is none. It
// returns an error when that cannot be told.
func AgentAbove(pid uint32) (string, error) {
	ps, err := proctree.List()
	if err != nil {
		return "", err
	}
	var root func(proctree.Proc) bool
	if runtime.GOOS == "windows" {
		root = windowsRoot
	}
	return agentAbove(pid, ps, proctree.Describe, root, markedBy)
}

// Callers lists the programs behind pid, nearest first, for the record of
// who changed a setting.
func Callers(pid uint32) string {
	ps, err := proctree.List()
	if err != nil {
		return ""
	}
	by := make(map[uint32]proctree.Proc, len(ps))
	for _, p := range ps {
		by[p.PID] = p
	}
	self, ok := by[pid]
	if !ok {
		return ""
	}
	names := []string{self.Name}
	for _, p := range ancestors(self, by) {
		if len(names) == 6 {
			break
		}
		names = append(names, p.Name)
	}
	return strings.Join(names, " < ")
}

// ErrOrphan: whoever started the process has exited. On Windows that hides
// the rest of the chain, and it is common: Git Bash runs every script
// through a helper process that exits at once.
var ErrOrphan = errors.New("the program that started this one has already exited, so AgentV Shield cannot tell whether an AI agent is behind it; use the AgentV Shield window, or run the command directly in a new PowerShell or Command Prompt window")

// windowsRoot reports whether a process normally has no living parent: the
// desktop shell and the system processes above it. The path is checked, as
// anyone can name a program explorer.exe.
func windowsRoot(p proctree.Proc) bool {
	switch strings.ToLower(p.Name) {
	case "explorer.exe", "wininit.exe", "winlogon.exe", "csrss.exe", "smss.exe", "services.exe", "system":
	default:
		return false
	}
	if p.Exe == "" {
		return true // a system process: not readable without administrator rights
	}
	win := os.Getenv("SystemRoot")
	dir := filepath.Dir(p.Exe)
	return win != "" && (strings.EqualFold(dir, filepath.Clean(win)) || strings.EqualFold(dir, filepath.Join(win, "System32")))
}

// agentAbove does the work of AgentAbove. isRoot is nil on systems that give
// orphans a new parent; there a cut chain cannot be seen.
func agentAbove(pid uint32, ps []proctree.Proc, describe func(proctree.Proc) proctree.Proc, isRoot func(proctree.Proc) bool, marked func(proctree.Proc) string) (string, error) {
	by := make(map[uint32]proctree.Proc, len(ps))
	for _, p := range ps {
		by[p.PID] = p
	}
	self, ok := by[pid]
	if !ok {
		return "", fmt.Errorf("process %d is gone", pid)
	}
	chain := ancestors(self, by)
	procs := append([]proctree.Proc{self}, chain...)
	for i, p := range procs {
		d := describe(p)
		d.TTY = p.TTY
		procs[i] = d
		if a := Detect(d); a != "" {
			return a, nil
		}
		// `agentv run -- <command>` supervises an agent we may not know.
		if base(d.Name) == "agentv" && strings.HasPrefix(strings.TrimSpace(ArgsOf(d.Cmdline)), "run ") {
			return "started by agentv run", nil
		}
	}
	if marked != nil {
		for _, p := range procs {
			if a := marked(p); a != "" {
				return a, nil
			}
		}
	}
	if len(chain) >= maxAncestors {
		// Nesting shells must not push the agent out of sight.
		return "", fmt.Errorf("process %d is nested too deeply to tell who started it", pid)
	}
	if detached(procs) {
		return "", ErrDetached
	}
	if isRoot != nil {
		top := self
		if len(chain) > 0 {
			top = chain[len(chain)-1]
		}
		if par, ok := by[top.PPID]; (!ok || par.PID == 0 || younger(par, top)) && !isRoot(describe(top)) {
			return "", ErrOrphan
		}
	}
	return "", nil
}
