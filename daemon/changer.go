package daemon

import (
	"errors"
	"fmt"
	"net"

	"github.com/agentv-dev/agentv-shield/adapters/agentwatch"
	"github.com/agentv-dev/agentv-shield/daemon/pipeline"
	"github.com/agentv-dev/agentv-shield/daemon/server"
	"github.com/agentv-dev/agentv-shield/event"
)

// noAgentChanger accepts changes to AgentV Shield's own protection from the
// tray app and from the user's terminal, but not from a process an AI agent
// started. Without it an agent that cannot answer its own Pause could put
// the rule back in Watch mode, or make the pause time out to "allow".
//
// The caller comes from the operating system, not from anything it sends.
// An agent that detaches a process from its own tree (a scheduled task, a
// double fork) is not recognised: see the threat model, S7.
func noAgentChanger(tray func(net.Conn) (string, error)) func(net.Conn) (string, error) {
	return func(c net.Conn) (string, error) {
		if c == nil {
			return "", errors.New("unknown caller")
		}
		pid, err := server.ClientPID(c)
		if errors.Is(err, errors.ErrUnsupported) {
			return "user (caller not verifiable on this system)", nil
		}
		if err != nil {
			return "", fmt.Errorf("cannot identify the caller: %w", err)
		}
		// The tray may have been opened from an agent's shell; its window
		// is still the user's.
		if tray != nil {
			if by, err := tray(c); err == nil {
				return "user via " + by, nil
			}
		}
		agent, err := agentwatch.AgentAbove(pid)
		if err != nil {
			return "", fmt.Errorf("cannot identify the caller: %w", err)
		}
		if agent != "" {
			return "", fmt.Errorf("an AI agent (%s) may not change AgentV Shield's settings or stop it; use the tray app or run the command in your own terminal", agent)
		}
		return "user via command line", nil
	}
}

func recordChange(pl *pipeline.Pipeline, ch server.Change) {
	target, details := "settings changed: "+ch.What, map[string]any{"by": ch.By}
	if ch.Refused != "" {
		target, details = "refused change: "+ch.What, map[string]any{"refused": ch.Refused, "tamper": true}
	}
	pl.Process(pipeline.Capture{Layer: event.LayerDaemon, Agent: event.Agent{Name: "agentv", DetectedBy: "self"}, Action: event.ToolOther, Tool: "agentvd",
		Target: target, Phase: "meta", Details: details})
}
