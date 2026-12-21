package server

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/agentv-dev/agentv-shield/daemon/gitinfo"
	"github.com/agentv-dev/agentv-shield/daemon/pipeline"
	"github.com/agentv-dev/agentv-shield/event"
	"github.com/agentv-dev/agentv-shield/rules/inject"
)

// IngestPath receives events from AgentV Shield's own capture processes
// (`agentv run`, the MCP proxy). Same token and guards as the hook.
const IngestPath = "/v1/ingest"

// IngestRequest is one captured action.
type IngestRequest struct {
	Layer          event.Layer      `json:"layer"`
	Agent          event.Agent      `json:"agent"`
	SessionID      string           `json:"session_id"`
	CWD            string           `json:"cwd"`
	Action         event.ActionType `json:"action"`
	Tool           string           `json:"tool"`
	Target         string           `json:"target"`
	Path           string           `json:"path,omitempty"` // file actions: the file, for path rules
	Raw            string           `json:"raw,omitempty"`
	Shell          string           `json:"shell,omitempty"`
	Details        map[string]any   `json:"details,omitempty"`
	Phase          string           `json:"phase"` // pre | post | meta
	Synchronous    bool             `json:"synchronous"`
	CorrelationKey string           `json:"correlation_key,omitempty"`
	// Content is scanned for prompt injection and never stored.
	Content string `json:"content,omitempty"`
}

// IngestResponse tells a synchronous caller what to do.
type IngestResponse struct {
	Decision string          `json:"decision"` // proceed | ask | deny
	EventID  string          `json:"event_id,omitempty"`
	Rules    []event.RuleHit `json:"rules,omitempty"`
	Reason   string          `json:"reason,omitempty"`
}

var allowedLayers = map[event.Layer]bool{event.LayerProcess: true, event.LayerMCP: true, event.LayerFS: true}

func (h *HookHandler) ingest(w http.ResponseWriter, r *http.Request) {
	h.reqs.Add(1)
	if !h.authorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxHookBody+1))
	if err != nil || len(body) > MaxHookBody {
		http.Error(w, "too large", http.StatusRequestEntityTooLarge)
		return
	}
	var in IngestRequest
	if err := json.Unmarshal(body, &in); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	if !allowedLayers[in.Layer] || in.Action == "" {
		http.Error(w, "unsupported layer or missing action", http.StatusBadRequest)
		return
	}
	if in.Details == nil {
		in.Details = map[string]any{}
	}
	gi := gitinfo.Lookup(in.CWD)
	c := pipeline.Capture{
		Layer: in.Layer, Agent: in.Agent, SessionID: in.SessionID, CWD: in.CWD, Workspace: gi.Root, GitBranch: gi.Branch,
		Action: in.Action, Tool: in.Tool, Target: in.Target, Raw: in.Raw, Shell: in.Shell, Details: in.Details,
		Phase: in.Phase, Synchronous: in.Synchronous && in.Phase == "pre", CorrelationKey: in.CorrelationKey,
		Path: in.Path,
	}
	if in.Content != "" {
		if res := inject.Scan(in.Content); res.Score > 0 {
			c.Details["injection"] = res.Map()
		}
		c.Details["content_bytes"] = len(in.Content)
	}
	if !c.Synchronous {
		// Nothing to decide: answer at once, record in the background.
		go h.Pipeline.Process(c)
		writeJSON(w, IngestResponse{Decision: "proceed"})
		return
	}
	ev, outcome, hits := h.Pipeline.Process(c)
	resp := IngestResponse{Decision: "proceed", EventID: ev.ID, Rules: hits}
	switch outcome {
	case pipeline.Ask:
		resp.Decision = "ask"
	case pipeline.Deny:
		resp.Decision = "deny"
	}
	if len(hits) > 0 {
		resp.Reason = hits[0].Explain + " [rule " + hits[0].ID + "]"
	}
	writeJSON(w, resp)
}
