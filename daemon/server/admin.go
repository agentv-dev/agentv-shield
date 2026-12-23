package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"slices"
	"strconv"
	"time"

	"github.com/agentv-dev/agentv-shield/daemon/broker"
	"github.com/agentv-dev/agentv-shield/daemon/store"
	"github.com/agentv-dev/agentv-shield/event"
	"github.com/agentv-dev/agentv-shield/rules/engine"
)

// AdminHandler is the full-privilege local API (CLI, tray, IDE extension).
// It is only reachable over the per-user pipe/socket and also requires the
// admin token held in the OS keystore.
type AdminHandler struct {
	Store   *store.Store
	Token   string
	Started time.Time
	Version string
	Rules   func() []engine.Rule
	// Managed reports rules whose mode the organisation policy sets.
	Managed func(id string) bool
	// TeamKick runs a team sync now.
	TeamKick func()
	// Shutdown stops the daemon (used by `agentv update`).
	Shutdown func(reason string)
	HookAddr string
	Keystore bool
	DataDir  string
	// HookStats reports hook connections opened and requests served.
	HookStats func() (conns, requests int64)
	// Gateway reports gateway status (nil when disabled).
	Gateway func() *GatewayStatus
	// Broker serves the live stream and Pause decisions (M3).
	Broker *broker.Broker
	// Control applies settings changes.
	Control UIControl
	// CheckDecider, if set, vets the process answering a Pause prompt (by
	// its connection) and returns a label for the record.
	CheckDecider func(c net.Conn) (string, error)
	// CheckChanger, if set, vets the process asking to change settings,
	// rule modes or the allowlist, or to stop the daemon.
	CheckChanger func(c net.Conn) (string, error)
	// OnChange, if set, records an accepted or refused change.
	OnChange func(Change)
	// Problems lists what does not work, in words for the user.
	Problems func() []string
}

// Change is a request to change how AgentV Shield protects the user.
type Change struct {
	What    string // e.g. "rule rce.download_and_execute: mode watch"
	By      string // who asked, when accepted
	Refused string // why it was refused, "" when accepted
	Agent   string // the AI agent behind a refused request, if known
}

// AgentError refuses a change because an AI agent asked for it.
type AgentError struct{ Agent string }

func (e *AgentError) Error() string {
	return fmt.Sprintf("an AI agent (%s) may not change AgentV Shield's settings or stop it; use the tray app or run the command in your own terminal", e.Agent)
}

// mayChange vets the caller of a protection-changing request. When it
// returns false it has already replied and recorded the refusal.
func (a *AdminHandler) mayChange(w http.ResponseWriter, r *http.Request, what string) (by string, ok bool) {
	if a.CheckChanger == nil {
		return "user", true
	}
	conn, _ := r.Context().Value(connKey{}).(net.Conn)
	by, err := a.CheckChanger(conn)
	if err != nil {
		if a.OnChange != nil {
			ch := Change{What: what, Refused: err.Error()}
			var ae *AgentError
			if errors.As(err, &ae) {
				ch.Agent = ae.Agent
			}
			a.OnChange(ch)
		}
		http.Error(w, err.Error(), http.StatusForbidden)
		return "", false
	}
	return by, true
}

func (a *AdminHandler) changed(what, by string) {
	if a.OnChange != nil {
		a.OnChange(Change{What: what, By: by})
	}
}

type connKey struct{}

// ConnContext stores the connection in the request context so handlers can
// identify the calling process. Use it as http.Server.ConnContext.
func ConnContext(ctx context.Context, c net.Conn) context.Context {
	return context.WithValue(ctx, connKey{}, c)
}

func (a *AdminHandler) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", a.status)
	mux.HandleFunc("GET /v1/events", a.events)
	mux.HandleFunc("DELETE /v1/events", a.eventsClear)
	mux.HandleFunc("GET /v1/export", a.export)
	mux.HandleFunc("GET /v1/verify", a.verify)
	mux.HandleFunc("GET /v1/rules", a.rules)
	mux.HandleFunc("POST /v1/team/sync", a.teamSync)
	mux.HandleFunc("POST /v1/shutdown", a.shutdown)
	a.uiRoutes(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := []byte(r.Header.Get("X-AgentVShield-Admin"))
		if a.Token == "" || subtle.ConstantTimeCompare(got, []byte(a.Token)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// Status is returned by GET /v1/status.
type Status struct {
	State     string         `json:"state"` // watching | enforcing
	Version   string         `json:"version"`
	Uptime    string         `json:"uptime"`
	HookAddr  string         `json:"hook_addr"`
	Keystore  bool           `json:"keystore"`
	DataDir   string         `json:"data_dir"`
	Today     store.Stats    `json:"today"`
	Dropped   int64          `json:"dropped"`
	Written   int64          `json:"written"`
	Rules     int            `json:"rules"`
	Enforcing int            `json:"rules_enforcing"`
	HookConns int64          `json:"hook_connections"`
	HookReqs  int64          `json:"hook_requests"`
	Gateway   *GatewayStatus `json:"gateway,omitempty"`
	Memory    MemStatus      `json:"memory"`
	UIClients int            `json:"ui_clients"`
	Problems  []string       `json:"problems,omitempty"`
}

// MemStatus is the Go runtime's view of the daemon's memory.
type MemStatus struct {
	HeapInUseMB float64 `json:"heap_inuse_mb"`
	StackMB     float64 `json:"stack_mb"`
	GoSysMB     float64 `json:"go_sys_mb"` // everything the Go runtime obtained from the OS
	Goroutines  int     `json:"goroutines"`
	NumGC       uint32  `json:"num_gc"`
}

// GatewayStatus describes the HTTP(S) gateway.
type GatewayStatus struct {
	Addr          string   `json:"addr"`
	ProxyURL      string   `json:"proxy_url"`
	CACert        string   `json:"ca_cert"`
	CAFingerprint string   `json:"ca_sha256"`
	CAPermitted   []string `json:"ca_permitted"`
	Active        int64    `json:"active_connections"`
	Inspected     int64    `json:"inspected_requests"`
	Tunnels       int64    `json:"tunnels"`
	PriceVersion  string   `json:"price_table"`
}

func (a *AdminHandler) status(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	midnight := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	st, err := a.Store.Stats(midnight)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	rules := a.Rules()
	enf := 0
	for _, r := range rules {
		if r.Mode == "enforce" {
			enf++
		}
	}
	state := "watching"
	if enf > 0 {
		state = "enforcing"
	}
	out := Status{State: state, Version: a.Version, Uptime: time.Since(a.Started).Round(time.Second).String(), HookAddr: a.HookAddr,
		Keystore: a.Keystore, DataDir: a.DataDir, Today: st, Dropped: a.Store.Dropped(), Written: a.Store.Written(), Rules: len(rules), Enforcing: enf}
	if a.HookStats != nil {
		out.HookConns, out.HookReqs = a.HookStats()
	}
	if a.Gateway != nil {
		out.Gateway = a.Gateway()
	}
	if a.Broker != nil {
		out.UIClients = a.Broker.UIClients()
	}
	if a.Problems != nil {
		out.Problems = a.Problems()
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	mb := func(b uint64) float64 { return float64(b*10/(1<<20)) / 10 }
	out.Memory = MemStatus{HeapInUseMB: mb(ms.HeapInuse), StackMB: mb(ms.StackInuse), GoSysMB: mb(ms.Sys), Goroutines: runtime.NumGoroutine(), NumGC: ms.NumGC}
	writeJSON(w, out)
}

func (a *AdminHandler) events(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.Filter{SessionID: q.Get("session"), Agent: q.Get("agent"), Workspace: q.Get("workspace"), Action: q.Get("action"), MinSeverity: event.Severity(q.Get("severity"))}
	f.Under = q["under"]
	f.Limit, _ = strconv.Atoi(q.Get("limit"))
	if s := q.Get("since"); s != "" {
		if d, err := time.ParseDuration(s); err == nil {
			f.Since = time.Now().Add(-d)
		}
	}
	evs, err := a.Store.List(f)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	if evs == nil {
		evs = []event.Event{}
	}
	writeJSON(w, evs)
}

func (a *AdminHandler) verify(w http.ResponseWriter, r *http.Request) {
	a.Store.Flush()
	res, err := a.Store.Verify()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	writeJSON(w, res)
}

func canPause(r engine.Rule) bool {
	return r.Severity == "pause" && (len(r.Actions) == 0 ||
		slices.ContainsFunc(r.Actions, func(a string) bool { return a != string(event.NetRequest) && a != string(event.LLMCall) }))
}

func (a *AdminHandler) rules(w http.ResponseWriter, r *http.Request) {
	type rr struct {
		ID          string `json:"id"`
		Description string `json:"description"`
		Severity    string `json:"severity"`
		Mode        string `json:"mode"`
		Managed     bool   `json:"managed,omitempty"`
		// CanPause is false for warnings, and for rules about network
		// requests, which the gateway sees but cannot hold.
		CanPause bool `json:"can_pause"`
	}
	var out []rr
	for _, x := range a.Rules() {
		out = append(out, rr{x.ID, x.Description, x.Severity, x.Mode, a.Managed != nil && a.Managed(x.ID), canPause(x)})
	}
	writeJSON(w, out)
}

// teamSync asks the team syncer to run now (after `agentv team join`).
func (a *AdminHandler) teamSync(w http.ResponseWriter, r *http.Request) {
	if a.TeamKick == nil {
		http.Error(w, "team sync unavailable", http.StatusServiceUnavailable)
		return
	}
	a.TeamKick()
	w.WriteHeader(http.StatusAccepted)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

// shutdown stops the daemon after replying. Only the CLI asks for it, and
// not on behalf of an agent (one running as the same user could still kill
// the process; self.tamper flags agents that try).
func (a *AdminHandler) shutdown(w http.ResponseWriter, r *http.Request) {
	if a.Shutdown == nil {
		http.Error(w, "shutdown unavailable", http.StatusServiceUnavailable)
		return
	}
	if _, ok := a.mayChange(w, r, "stop agentvd"); !ok {
		return
	}
	var in struct {
		Reason string `json:"reason"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in)
	if in.Reason == "" {
		in.Reason = "requested"
	}
	w.WriteHeader(http.StatusAccepted)
	go a.Shutdown(in.Reason)
}

// ExportPage is the number of events in one page of /v1/export.
const ExportPage = 1000

// Export is one page of the full history, oldest first. Next is the value
// of "after" for the following page; 0 means there is none.
type Export struct {
	Events []event.Event `json:"events"`
	Next   int64         `json:"next"`
}

func (a *AdminHandler) export(w http.ResponseWriter, r *http.Request) {
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	evs, last, err := a.Store.After(after, ExportPage)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	out := Export{Events: evs}
	if len(evs) == ExportPage {
		out.Next = last
	}
	if out.Events == nil {
		out.Events = []event.Event{}
	}
	writeJSON(w, out)
}
