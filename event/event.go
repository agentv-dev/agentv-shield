// Package event defines AgentV Shield's normalised, versioned event schema.
// Every capture layer (hooks, proxy, MCP, process, filesystem) emits Event;
// the rule engine and store never care which layer produced it.
package event

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"time"
)

// SchemaVersion is bumped on any incompatible change to Event.
const SchemaVersion = 1

type ActionType string

const (
	Exec           ActionType = "exec"
	FileRead       ActionType = "file_read"
	FileWrite      ActionType = "file_write"
	NetRequest     ActionType = "net_request"
	LLMCall        ActionType = "llm_call"
	MCPCall        ActionType = "mcp_call"
	PackageInstall ActionType = "package_install"
	GitOp          ActionType = "git_op"
	// Additions to the brief's list (schema v1): lifecycle and meta events.
	SessionStart ActionType = "session_start"
	SessionEnd   ActionType = "session_end"
	UserPrompt   ActionType = "user_prompt"
	ConfigChange ActionType = "config_change"
	ToolOther    ActionType = "tool_other"
)

type Severity string

const (
	Log   Severity = "log"
	Warn  Severity = "warn"
	Pause Severity = "pause"
)

// Rank orders severities so the highest can win.
func (s Severity) Rank() int {
	switch s {
	case Warn:
		return 1
	case Pause:
		return 2
	}
	return 0
}

type Decision string

const (
	AutoAllowed Decision = "auto_allowed"
	UserAllowed Decision = "user_allowed"
	UserStopped Decision = "user_stopped"
	AutoStopped Decision = "auto_stopped"
	// DeferredToAgent: AgentV Shield asked the agent's own permission prompt
	// (e.g. Claude Code "ask") to obtain the human decision.
	DeferredToAgent Decision = "deferred_to_agent"
)

type Layer string

const (
	LayerHook    Layer = "hook"
	LayerProxy   Layer = "proxy"
	LayerMCP     Layer = "mcp"
	LayerProcess Layer = "process"
	LayerFS      Layer = "fs"
	LayerDaemon  Layer = "daemon"
)

type Agent struct {
	Name       string `json:"name"`
	Version    string `json:"version,omitempty"`
	DetectedBy string `json:"detected_by"`
}

// RuleHit records one rule that matched, with its explanation.
type RuleHit struct {
	ID       string   `json:"id"`
	Severity Severity `json:"severity"`
	Mode     string   `json:"mode"`
	Explain  string   `json:"explain"`
}

type Event struct {
	SchemaVersion int        `json:"schema_version"`
	ID            string     `json:"id"`
	ParentID      string     `json:"parent_id,omitempty"`
	Timestamp     time.Time  `json:"timestamp"`
	DeviceID      string     `json:"device_id"`
	User          string     `json:"user"`
	Agent         Agent      `json:"agent"`
	Model         string     `json:"model,omitempty"`
	SessionID     string     `json:"session_id,omitempty"`
	Workspace     string     `json:"workspace,omitempty"`
	Layer         Layer      `json:"layer"`
	ActionType    ActionType `json:"action_type"`
	Tool          string     `json:"tool,omitempty"`
	Target        string     `json:"target"` // redacted
	// Details is a redacted, action-specific object. Encrypted at rest.
	Details           map[string]any `json:"details,omitempty"`
	TokensIn          int64          `json:"tokens_in,omitempty"`
	TokensOut         int64          `json:"tokens_out,omitempty"`
	CostUSD           float64        `json:"cost_usd,omitempty"`
	Severity          Severity       `json:"severity"`
	RuleIDs           []string       `json:"rule_ids,omitempty"`
	Hits              []RuleHit      `json:"hits,omitempty"`
	Decision          Decision       `json:"decision"`
	DecisionLatencyMS float64        `json:"decision_latency_ms"`
	// Redactions counts secrets removed, by detector id.
	Redactions map[string]int `json:"redactions,omitempty"`
	// Fingerprints are short hashes of redacted secrets, letting rules
	// correlate "secret read" with "same secret sent" without storing it.
	Fingerprints      []string `json:"fingerprints,omitempty"`
	CaptureConfidence string   `json:"capture_confidence,omitempty"` // full | metadata_only
}

// NewID returns a time-ordered, 128-bit random identifier (hex).
func NewID() string {
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], uint64(time.Now().UnixNano()))
	_, _ = rand.Read(b[8:])
	return hex.EncodeToString(b[:])
}
