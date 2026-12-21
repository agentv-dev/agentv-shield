package claudecode

import (
	"encoding/json"
	"strings"

	"github.com/agentv-dev/agentv-shield/event"
)

// Outcome is the pipeline's decision for a PreToolUse event.
type Outcome int

const (
	// Proceed: return no decision. Claude Code's own permission flow
	// continues untouched. We never return "allow" — that would bypass the
	// user's existing permission prompts (DECISIONS D-003).
	Proceed Outcome = iota
	// Ask: hold the action for a human decision via Claude Code's prompt.
	Ask
	// Deny: stop the action.
	Deny
)

// Response renders the hook HTTP response body (nil = empty 200).
func Response(o Outcome, hits []event.RuleHit) []byte {
	if o == Proceed {
		return nil
	}
	decision := "ask"
	if o == Deny {
		decision = "deny"
	}
	var reasons []string
	for _, h := range hits {
		reasons = append(reasons, h.Explain+" [rule "+h.ID+"]")
	}
	body := map[string]any{
		"hookSpecificOutput": map[string]any{
			"hookEventName":            "PreToolUse",
			"permissionDecision":       decision,
			"permissionDecisionReason": "AgentV Shield: " + strings.Join(reasons, "; "),
		},
	}
	b, _ := json.Marshal(body)
	return b
}
