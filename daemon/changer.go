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
			return "", &server.AgentError{Agent: agent}
		}
		if chain := agentwatch.Callers(pid); chain != "" {
			return "user via command line (" + chain + ")", nil
		}
		return "user via command line", nil
	}
}

// recordChange stores an accepted change quietly. A refused one goes through
// the rules (self.tamper), so the user is told at once, and is attributed to
// the agent that tried.
func recordChange(pl *pipeline.Pipeline, ch server.Change) {
	c := pipeline.Capture{Layer: event.LayerDaemon, Agent: event.Agent{Name: "agentv", DetectedBy: "self"}, Action: event.ToolOther, Tool: "agentvd",
		Target: "settings changed: " + ch.What, Phase: "meta", Details: map[string]any{"by": ch.By}}
	if ch.Refused != "" {
		c.Target, c.Refused = "refused change: "+ch.What, true
		c.Details = map[string]any{"refused": ch.Refused, "tamper": true}
		if ch.Agent != "" {
			c.Agent = event.Agent{Name: ch.Agent, DetectedBy: "process"}
		}
	}
	pl.Process(c)
}
