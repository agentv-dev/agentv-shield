package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/agentv-dev/agentv-shield/daemon/broker"
)

// Settings are the user-editable options exposed to the tray app.
type Settings struct {
	TrustedDomains     []string          `json:"trusted_domains"`
	GatewayBypass      []string          `json:"gateway_bypass"`
	PauseTimeoutSec    int               `json:"pause_timeout_sec"`
	PauseTimeoutAction string            `json:"pause_timeout_action"`
	RetentionDays      int               `json:"retention_days"`
	SupplyLookups      *bool             `json:"supply_chain_lookups,omitempty"`
	RuleModes          map[string]string `json:"rule_modes"`
	// Read-only facts shown in the privacy panel.
	DataDir        string `json:"data_dir"`
	ContentStored  string `json:"content_stored"`
	TeamConnected  bool   `json:"team_connected"`
	HookTimeoutSec int    `json:"hook_timeout_sec"`
}

// UIControl is implemented by the daemon: settings that need a reload.
type UIControl interface {
	Settings() Settings
	SetSettings(Settings) error
	SetRuleMode(ruleID, mode string) error
	SetRuleModes(ruleIDs []string, mode string) error
}

func (a *AdminHandler) uiRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/stream", a.stream)
	mux.HandleFunc("GET /v1/pending", a.pendingList)
	mux.HandleFunc("POST /v1/decide", a.decide)
	mux.HandleFunc("GET /v1/sessions", a.sessions)
	mux.HandleFunc("GET /v1/allowlist", a.allowList)
	mux.HandleFunc("DELETE /v1/allowlist/{id}", a.allowRemove)
	mux.HandleFunc("GET /v1/settings", a.settingsGet)
	mux.HandleFunc("PUT /v1/settings", a.settingsPut)
	mux.HandleFunc("PUT /v1/rules/{id}/mode", a.ruleMode)
	mux.HandleFunc("PUT /v1/pausing", a.pausing)
}

// stream sends newline-delimited JSON messages: a hello snapshot, then
// events, pending prompts and resolutions as they happen, and a ping every
// 15 s. ?ui=1 marks a client able to answer Pause prompts.
func (a *AdminHandler) stream(w http.ResponseWriter, r *http.Request) {
	if a.Broker == nil {
		http.Error(w, "stream unavailable", http.StatusServiceUnavailable)
		return
	}
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	ch, hello, cancel := a.Broker.Subscribe(r.URL.Query().Get("ui") == "1")
	defer cancel()
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Cache-Control", "no-store")
	enc := json.NewEncoder(w)
	if err := enc.Encode(hello); err != nil {
		return
	}
	fl.Flush()
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case m := <-ch:
			if enc.Encode(m) != nil {
				return
			}
			fl.Flush()
		case <-tick.C:
			if enc.Encode(broker.Msg{Type: "ping"}) != nil {
				return
			}
			fl.Flush()
		}
	}
}

func (a *AdminHandler) pendingList(w http.ResponseWriter, r *http.Request) {
	if a.Broker == nil {
		writeJSON(w, []any{})
		return
	}
	writeJSON(w, a.Broker.PendingList())
}

type decideReq struct {
	ID     string        `json:"id"`
	Choice broker.Choice `json:"choice"`
	Scope  string        `json:"scope"`
}

func (a *AdminHandler) decide(w http.ResponseWriter, r *http.Request) {
	if a.Broker == nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	var req decideReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	by := "user"
	if c := r.Header.Get("X-AgentVShield-Client"); c != "" && len(c) < 64 {
		by = "user via " + c
	}
	if a.CheckDecider != nil {
		conn, _ := r.Context().Value(connKey{}).(net.Conn)
		label, err := a.CheckDecider(conn)
		if err != nil {
			http.Error(w, "only the AgentV Shield tray app can answer paused actions: "+err.Error(), http.StatusForbidden)
			return
		}
		by = "user via " + label
	}
	err := a.Broker.Resolve(req.ID, req.Choice, req.Scope, by)
	switch {
	case errors.Is(err, broker.ErrUnknown):
		http.Error(w, err.Error(), http.StatusNotFound)
	case errors.Is(err, broker.ErrChoice):
		http.Error(w, err.Error(), http.StatusBadRequest)
	case err != nil:
		http.Error(w, err.Error(), http.StatusInternalServerError)
	default:
		writeJSON(w, map[string]string{"status": "ok"})
	}
}

func (a *AdminHandler) sessions(w http.ResponseWriter, r *http.Request) {
	since := time.Now().Add(-7 * 24 * time.Hour)
	if s := r.URL.Query().Get("since"); s != "" {
		if d, err := time.ParseDuration(s); err == nil {
			since = time.Now().Add(-d)
		}
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	out, err := a.Store.Sessions(since, limit, r.URL.Query()["under"]...)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	writeJSON(w, out)
}

func (a *AdminHandler) allowList(w http.ResponseWriter, r *http.Request) {
	if a.Broker == nil || a.Broker.Allow == nil {
		writeJSON(w, map[string]any{"entries": []any{}, "rejected": 0})
		return
	}
	writeJSON(w, map[string]any{"entries": a.Broker.Allow.List(), "rejected": a.Broker.Allow.Rejected})
}

func (a *AdminHandler) allowRemove(w http.ResponseWriter, r *http.Request) {
	if a.Broker == nil || a.Broker.Allow == nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	what := "allowlist: remove entry " + clip(r.PathValue("id"))
	by, ok := a.mayChange(w, r, what)
	if !ok {
		return
	}
	found, err := a.Broker.Allow.Remove(r.PathValue("id"))
	switch {
	case err != nil:
		http.Error(w, "could not save: "+err.Error(), http.StatusInternalServerError)
		return
	case !found:
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	a.changed(what, by)
	writeJSON(w, map[string]string{"status": "ok"})
}

// clip bounds caller-supplied text that goes into an event.
func clip(s string) string {
	if len(s) > 80 {
		return strings.ToValidUTF8(s[:80], "") + "..."
	}
	return s
}

func (a *AdminHandler) settingsGet(w http.ResponseWriter, r *http.Request) {
	if a.Control == nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, a.Control.Settings())
}

func (a *AdminHandler) settingsPut(w http.ResponseWriter, r *http.Request) {
	if a.Control == nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	var s Settings
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&s); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	what := fmt.Sprintf("settings: pause timeout %ds then %s, %d trusted domains, %d gateway bypasses, keep events %d days",
		s.PauseTimeoutSec, clip(s.PauseTimeoutAction), len(s.TrustedDomains), len(s.GatewayBypass), s.RetentionDays)
	by, ok := a.mayChange(w, r, what)
	if !ok {
		return
	}
	if err := a.Control.SetSettings(s); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	a.changed(what, by)
	writeJSON(w, a.Control.Settings())
}

// pausing sets every rule that can pause, and that the user controls, to
// one mode.
func (a *AdminHandler) pausing(w http.ResponseWriter, r *http.Request) {
	if a.Control == nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	var body struct {
		Mode string `json:"mode"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&body); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var ids []string
	for _, x := range a.Rules() {
		if canPause(x) && x.Mode != "off" && (a.Managed == nil || !a.Managed(x.ID)) {
			ids = append(ids, x.ID)
		}
	}
	what := fmt.Sprintf("all %d dangerous rules: mode %s", len(ids), clip(body.Mode))
	by, ok := a.mayChange(w, r, what)
	if !ok {
		return
	}
	if err := a.Control.SetRuleModes(ids, body.Mode); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	a.changed(what, by)
	writeJSON(w, map[string]int{"rules": len(ids)})
}

func (a *AdminHandler) ruleMode(w http.ResponseWriter, r *http.Request) {
	if a.Control == nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	var body struct {
		Mode string `json:"mode"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&body); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	what := "rule " + clip(r.PathValue("id")) + ": mode " + clip(body.Mode)
	by, ok := a.mayChange(w, r, what)
	if !ok {
		return
	}
	if err := a.Control.SetRuleMode(r.PathValue("id"), body.Mode); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	a.changed(what, by)
	writeJSON(w, map[string]string{"status": "ok"})
}

// eventsClear deletes the recorded history. The deletion itself is recorded.
func (a *AdminHandler) eventsClear(w http.ResponseWriter, r *http.Request) {
	const what = "delete all recorded activity"
	by, ok := a.mayChange(w, r, what)
	if !ok {
		return
	}
	n, err := a.Store.Clear()
	if err != nil {
		http.Error(w, "could not delete: "+err.Error(), http.StatusInternalServerError)
		return
	}
	a.changed(what, by)
	writeJSON(w, map[string]int64{"deleted": n})
}
