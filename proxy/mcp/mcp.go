// Package mcp proxies Model Context Protocol servers so every tool call and
// result is recorded and checked: tools/call requests are evaluated before
// they reach the server (and can be held or blocked by Enforce-mode
// rules); results and tool lists are scanned for prompt injection after
// they are passed on, so the agent never waits for the scan.
//
// Transports, per the MCP specification (2026-07-28, verified 2026-12-20):
// stdio (one JSON-RPC message per line, no embedded newlines) and
// Streamable HTTP (single endpoint; POST bodies carry one message; the
// response is application/json or a request-scoped text/event-stream).
// Older revisions' Mcp-Session-Id / GET streams are passed through.
package mcp

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/agentv-dev/agentv-shield/daemon/server"
	"github.com/agentv-dev/agentv-shield/event"
)

// Sender delivers events to the daemon (adapters/ingest.Client).
type Sender interface {
	Send(r server.IngestRequest, timeout time.Duration) server.IngestResponse
}

// Config describes one proxied server.
type Config struct {
	Server    string // name used in events (e.g. "github")
	Agent     event.Agent
	SessionID string
	CWD       string
	// HoldTimeout bounds how long a tools/call waits for a decision
	// (pause timeout + margin).
	HoldTimeout time.Duration
}

// message is the subset of a JSON-RPC message the proxy inspects.
type message struct {
	ID     json.RawMessage `json:"id,omitempty"`
	Method string          `json:"method,omitempty"`
	Params json.RawMessage `json:"params,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  json.RawMessage `json:"error,omitempty"`
}

func (m *message) isRequest() bool { return m.Method != "" && len(m.ID) > 0 && string(m.ID) != "null" }
func (m *message) isResponse() bool {
	return m.Method == "" && len(m.ID) > 0 && (m.Result != nil || m.Error != nil)
}

type callParams struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments"`
}

// pending remembers what a request was, to interpret its response.
type pending struct {
	method string
	tool   string
	start  time.Time
}

// preCall evaluates a tools/call before forwarding. It returns a
// JSON-RPC response to send back instead, or nil to forward.
func preCall(cfg *Config, s Sender, m *message) []byte {
	var p callParams
	_ = json.Unmarshal(m.Params, &p)
	target := cfg.Server + "/" + p.Name
	args := p.Arguments
	if args == nil {
		args = map[string]any{}
	}
	resp := s.Send(server.IngestRequest{
		Layer: event.LayerMCP, Agent: cfg.Agent, SessionID: cfg.SessionID, CWD: cfg.CWD,
		Action: event.MCPCall, Tool: "mcp__" + cfg.Server + "__" + p.Name, Target: target, Phase: "pre", Synchronous: true,
		CorrelationKey: corrKey(cfg, m.ID),
		Details:        map[string]any{"server": cfg.Server, "tool": p.Name, "arguments": args, "transport_proxy": true},
	}, cfg.HoldTimeout)
	switch resp.Decision {
	case "deny":
		return toolError(m.ID, "Blocked by AgentV Shield: "+resp.Reason)
	case "ask":
		// No human could be asked (tray not running) and the rule is in
		// Enforce mode: fail closed for this call, say why.
		return toolError(m.ID, "Paused by AgentV Shield and no decision was possible (is the tray app running?): "+resp.Reason)
	}
	return nil
}

// postResult records a response and scans its content for injections.
func postResult(cfg *Config, s Sender, m *message, p pending) {
	text, isErr := resultText(m)
	action, target, tool := event.MCPCall, cfg.Server+"/"+p.tool, "mcp__"+cfg.Server+"__"+p.tool
	details := map[string]any{"server": cfg.Server, "tool": p.tool, "duration_ms": float64(time.Since(p.start).Microseconds()) / 1000, "is_error": isErr}
	if p.method == "tools/list" {
		target, tool = cfg.Server+"/tools/list", "mcp__"+cfg.Server
		details["listing"] = true
		delete(details, "tool")
	}
	s.Send(server.IngestRequest{
		Layer: event.LayerMCP, Agent: cfg.Agent, SessionID: cfg.SessionID, CWD: cfg.CWD,
		Action: action, Tool: tool, Target: target, Phase: "post", CorrelationKey: corrKey(cfg, m.ID),
		Details: details, Content: text,
	}, 5*time.Second)
}

func corrKey(cfg *Config, id json.RawMessage) string {
	return "mcp:" + cfg.SessionID + ":" + cfg.Server + ":" + string(id)
}

// resultText gathers the text a result gives the model: content[] text,
// embedded resource text, structuredContent, tool descriptions (tools/list,
// where "tool poisoning" hides instructions) and error messages.
func resultText(m *message) (string, bool) {
	var b strings.Builder
	if m.Error != nil {
		var e struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(m.Error, &e)
		return e.Message, true
	}
	var r struct {
		Content []struct {
			Type     string `json:"type"`
			Text     string `json:"text"`
			Resource *struct {
				Text string `json:"text"`
			} `json:"resource"`
			Description string `json:"description"`
		} `json:"content"`
		Structured json.RawMessage `json:"structuredContent"`
		IsError    bool            `json:"isError"`
		Tools      []struct {
			Name        string          `json:"name"`
			Title       string          `json:"title"`
			Description string          `json:"description"`
			InputSchema json.RawMessage `json:"inputSchema"`
		} `json:"tools"`
	}
	if json.Unmarshal(m.Result, &r) != nil {
		return "", false
	}
	for _, c := range r.Content {
		b.WriteString(c.Text)
		b.WriteByte('\n')
		if c.Resource != nil {
			b.WriteString(c.Resource.Text)
			b.WriteByte('\n')
		}
		if c.Description != "" {
			b.WriteString(c.Description)
			b.WriteByte('\n')
		}
	}
	if len(r.Structured) > 0 && len(r.Structured) < 1<<20 {
		b.Write(r.Structured)
		b.WriteByte('\n')
	}
	for _, t := range r.Tools {
		b.WriteString(t.Title + "\n" + t.Description + "\n")
		if len(t.InputSchema) < 64<<10 {
			b.Write(t.InputSchema) // parameter descriptions can carry instructions too
			b.WriteByte('\n')
		}
	}
	return b.String(), r.IsError
}

// toolError is a tools/call result with isError, so the model sees why.
func toolError(id json.RawMessage, msg string) []byte {
	b, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": id,
		"result": map[string]any{"content": []any{map[string]any{"type": "text", "text": msg}}, "isError": true},
	})
	return b
}
