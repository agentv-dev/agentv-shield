// Package server exposes the daemon's two network surfaces:
//   - the hook ingest endpoint on loopback TCP (Claude Code http hooks need a
//     URL), authenticated with a write-only token;
//   - the admin API on a named pipe / Unix socket, restricted to the user.
package server

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/agentv-dev/agentv-shield/adapters/claudecode"
	"github.com/agentv-dev/agentv-shield/daemon/gitinfo"
	"github.com/agentv-dev/agentv-shield/daemon/pipeline"
	"github.com/agentv-dev/agentv-shield/event"
	"github.com/agentv-dev/agentv-shield/internal/hrtime"
	"github.com/agentv-dev/agentv-shield/rules/inject"
)

// MaxHookBody bounds a hook request (Write tool content can be large).
const MaxHookBody = 8 << 20

// HookHandler serves Claude Code hook POSTs.
type HookHandler struct {
	Pipeline *pipeline.Pipeline
	Token    string
	Started  time.Time

	conns, reqs atomic.Int64
}

// ConnState counts new TCP connections (to see whether clients keep them alive).
func (h *HookHandler) ConnState(_ net.Conn, s http.ConnState) {
	if s == http.StateNew {
		h.conns.Add(1)
	}
}

// Stats returns connections opened and hook requests served.
func (h *HookHandler) Stats() (int64, int64) { return h.conns.Load(), h.reqs.Load() }

func (h *HookHandler) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+claudecode.HookPath, h.claudeCode)
	mux.HandleFunc("POST "+IngestPath, h.ingest)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	return guard(mux)
}

// guard rejects browser-originated requests (DNS rebinding / drive-by POSTs
// from web pages) and non-loopback Host headers.
func guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Origin") != "" || r.Header.Get("Sec-Fetch-Site") != "" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		host := r.Host
		if i := strings.LastIndex(host, ":"); i >= 0 {
			host = host[:i]
		}
		if host != "127.0.0.1" && host != "localhost" && host != "[::1]" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (h *HookHandler) authorized(r *http.Request) bool {
	if h.Token == "" {
		return false // never treat an unset token as "no auth needed"
	}
	got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	return subtle.ConstantTimeCompare([]byte(got), []byte(h.Token)) == 1
}

func (h *HookHandler) claudeCode(w http.ResponseWriter, r *http.Request) {
	h.reqs.Add(1)
	if !h.authorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if ct := r.Header.Get("Content-Type"); ct != "" && !strings.HasPrefix(ct, "application/json") {
		http.Error(w, "unsupported media type", http.StatusUnsupportedMediaType)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxHookBody+1))
	if err != nil || len(body) > MaxHookBody {
		// Fail open (never break the agent because of us), but leave a
		// visible trace: an oversized payload was not inspected.
		if len(body) > MaxHookBody && h.Pipeline != nil {
			h.Pipeline.Process(pipeline.Capture{Layer: event.LayerHook, Agent: event.Agent{Name: "claude-code", DetectedBy: "hook"},
				Action: event.ToolOther, Tool: "uninspected", Phase: "meta", Confidence: "metadata_only",
				Target:  fmt.Sprintf("hook payload over %d MB was not inspected", MaxHookBody>>20),
				Details: map[string]any{"bytes_over_limit": true}})
		}
		w.WriteHeader(http.StatusOK)
		return
	}
	var in claudecode.HookInput
	if err := json.Unmarshal(body, &in); err != nil {
		slog.Warn("hook: bad JSON", "err", err)
		w.WriteHeader(http.StatusOK)
		return
	}
	if in.HookEventName == "ConfigChange" || in.HookEventName == "" {
		_ = json.Unmarshal(body, &in.Raw)
	}
	resp := h.handle(&in, r.UserAgent())
	if resp == nil {
		w.WriteHeader(http.StatusOK)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.Copy(w, bytes.NewReader(resp))
}

func (h *HookHandler) handle(in *claudecode.HookInput, ua string) []byte {
	t0 := hrtime.Now()
	defer func() {
		if d := hrtime.Since(t0); d > 5*time.Millisecond {
			slog.Warn("slow hook request", "ms", float64(d.Microseconds())/1000, "event", in.HookEventName, "tool", in.ToolName)
		}
	}()
	n := claudecode.Normalize(in)
	gi := gitinfo.Lookup(in.CWD)
	agent := event.Agent{Name: "claude-code", DetectedBy: "claude-code-hook", Version: versionFromUA(ua)}
	if in.AgentType != "" {
		agent.Name = "claude-code/" + in.AgentType
	}
	c := pipeline.Capture{
		Layer: event.LayerHook, Agent: agent, SessionID: in.SessionID, CWD: in.CWD,
		Workspace: gi.Root, GitBranch: gi.Branch, Action: n.Action, Tool: n.Tool,
		Target: n.Target, Path: n.Path, Raw: n.Raw, Shell: n.Shell, Details: n.Details,
		CorrelationKey: in.ToolUseID, Phase: n.Phase, Synchronous: in.HookEventName == "PreToolUse",
	}
	if c.Details == nil {
		c.Details = map[string]any{}
	}
	if in.PermissionMode != "" {
		c.Details["permission_mode"] = in.PermissionMode
	}
	if v, ok := in.Raw["model"].(string); ok && v != "" {
		c.Model = v
	}
	if text := claudecode.ResponseText(in); text != "" {
		// Content scanning is off the agent's critical path: answer now,
		// scan and record in the background.
		go func() {
			if r := inject.Scan(text); r.Score > 0 {
				c.Details["injection"] = r.Map()
			}
			h.Pipeline.Process(c)
		}()
		return nil
	}
	_, outcome, hits := h.Pipeline.Process(c)
	switch outcome {
	case pipeline.Ask:
		return claudecode.Response(claudecode.Ask, hits)
	case pipeline.Deny:
		return claudecode.Response(claudecode.Deny, hits)
	}
	return nil
}

// versionFromUA extracts a version from a User-Agent like "claude-cli/2.1.353 (...)".
func versionFromUA(ua string) string {
	for _, part := range strings.Fields(ua) {
		if i := strings.Index(part, "/"); i > 0 && strings.Contains(strings.ToLower(part[:i]), "claude") {
			return part[i+1:]
		}
	}
	return ""
}
