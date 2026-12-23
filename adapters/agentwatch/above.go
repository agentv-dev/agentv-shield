package agentwatch

import (
	"fmt"
	"strings"

	"github.com/agentv-dev/agentv-shield/internal/proctree"
)

// AgentAbove names the AI agent that process pid is, or that started it
// (directly or through shells and scripts), or "" when there is none.
func AgentAbove(pid uint32) (string, error) {
	ps, err := proctree.List()
	if err != nil {
		return "", err
	}
	return agentAbove(pid, ps, proctree.Describe)
}

func agentAbove(pid uint32, ps []proctree.Proc, describe func(proctree.Proc) proctree.Proc) (string, error) {
	by := make(map[uint32]proctree.Proc, len(ps))
	for _, p := range ps {
		by[p.PID] = p
	}
	self, ok := by[pid]
	if !ok {
		return "", fmt.Errorf("process %d is gone", pid)
	}
	chain := ancestors(self, by)
	for _, p := range append([]proctree.Proc{self}, chain...) {
		d := describe(p)
		if a := Detect(d); a != "" {
			return a, nil
		}
		// `agentv run -- <command>` supervises an agent we may not know.
		if base(d.Name) == "agentv" && strings.HasPrefix(strings.TrimSpace(ArgsOf(d.Cmdline)), "run ") {
			return "started by agentv run", nil
		}
	}
	if len(chain) >= maxAncestors {
		// Nesting shells must not push the agent out of sight.
		return "", fmt.Errorf("process %d is nested too deeply to tell who started it", pid)
	}
	return "", nil
}
