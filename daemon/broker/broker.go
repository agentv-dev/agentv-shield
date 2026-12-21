// Package broker fans events out to UI clients (tray app, VS Code) and
// holds Pause decisions until a human answers in a UI.
package broker

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/agentv-dev/agentv-shield/event"
)

// Choice is a user's answer to a Pause prompt.
type Choice string

const (
	AllowOnce   Choice = "allow_once"
	AlwaysAllow Choice = "always_allow"
	Stop        Choice = "stop"
)

// Msg is one line of the UI stream.
type Msg struct {
	Type     string       `json:"type"` // hello | event | pending | resolved | ping
	Event    *event.Event `json:"event,omitempty"`
	Pending  *Pending     `json:"pending,omitempty"`
	Resolved *Resolution  `json:"resolved,omitempty"`
	// hello only
	Recent      []*event.Event `json:"recent,omitempty"`
	PendingList []*Pending     `json:"pending_list,omitempty"`
}

// HitView describes one rule that fired, for display.
type HitView struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	Explain     string `json:"explain"`
	Severity    string `json:"severity"`
}

// Pending is an action held for a decision.
type Pending struct {
	ID            string    `json:"id"`
	EventID       string    `json:"event_id"`
	Agent         string    `json:"agent"`
	Session       string    `json:"session_id,omitempty"`
	Workspace     string    `json:"workspace,omitempty"`
	Action        string    `json:"action_type"`
	Tool          string    `json:"tool,omitempty"`
	Target        string    `json:"target"` // already redacted
	Rules         []HitView `json:"rules"`
	Created       time.Time `json:"created"`
	Deadline      time.Time `json:"deadline"`
	TimeoutAction string    `json:"timeout_action"` // stop | allow

	ch chan Resolution
}

// Resolution is the outcome of a Pending.
type Resolution struct {
	ID       string         `json:"id"`
	Choice   Choice         `json:"choice"`
	Scope    string         `json:"scope,omitempty"` // for always_allow: target | workspace
	By       string         `json:"by"`              // user | timeout | no_ui
	Decision event.Decision `json:"decision"`
	WaitMS   float64        `json:"wait_ms"`
}

// Describer returns a rule's description (for HitView).
type Describer func(ruleID string) string

// Broker is safe for concurrent use.
type Broker struct {
	mu      sync.Mutex
	subs    map[int]*sub
	nextID  int
	recent  []*event.Event
	pending map[string]*Pending

	Allow       *AllowList
	Describe    Describer
	Timeout     time.Duration
	TimeoutStop bool // true: stop on timeout (Enforce default); false: allow
	RecentLen   int
	// MaxPending bounds concurrent holds; beyond it, decisions are deferred
	// to the agent's own prompt rather than queueing without limit.
	MaxPending int
	closed     bool
	// now is replaceable in tests.
	now func() time.Time
}

type sub struct {
	ch chan Msg
	ui bool
}

// New returns a broker with the given pause timeout.
func New(timeout time.Duration, stopOnTimeout bool, allow *AllowList) *Broker {
	return &Broker{subs: map[int]*sub{}, pending: map[string]*Pending{}, Allow: allow,
		Timeout: timeout, TimeoutStop: stopOnTimeout, RecentLen: 300, MaxPending: 64, now: time.Now}
}

// Enqueue implements pipeline.Sink: it publishes the final event.
func (b *Broker) Enqueue(e *event.Event) bool {
	b.mu.Lock()
	b.recent = append(b.recent, e)
	if len(b.recent) > b.RecentLen {
		b.recent = b.recent[len(b.recent)-b.RecentLen:]
	}
	b.mu.Unlock()
	b.publish(Msg{Type: "event", Event: e})
	return true
}

func (b *Broker) publish(m Msg) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, s := range b.subs {
		select {
		case s.ch <- m:
		default: // slow client: drop rather than stall the pipeline
		}
	}
}

// Subscribe registers a stream client. ui=true marks a client that can
// answer Pause prompts (tray app); only those count for UIConnected.
func (b *Broker) Subscribe(ui bool) (<-chan Msg, Msg, func()) {
	b.mu.Lock()
	defer b.mu.Unlock()
	id := b.nextID
	b.nextID++
	s := &sub{ch: make(chan Msg, 512), ui: ui}
	b.subs[id] = s
	hello := Msg{Type: "hello", Recent: append([]*event.Event(nil), b.recent...)}
	for _, p := range b.pending {
		hello.PendingList = append(hello.PendingList, p)
	}
	return s.ch, hello, func() {
		b.mu.Lock()
		delete(b.subs, id)
		lastUI := ui && !b.uiConnectedLocked()
		b.mu.Unlock()
		if lastUI {
			// Nobody is left to answer: hand open prompts back to the
			// agent's own permission prompt instead of waiting them out.
			b.releaseAll("ui_disconnected", event.DeferredToAgent)
		}
	}
}

func (b *Broker) uiConnectedLocked() bool {
	for _, s := range b.subs {
		if s.ui {
			return true
		}
	}
	return false
}

// releaseAll resolves every open prompt with the given decision.
func (b *Broker) releaseAll(by string, d event.Decision) {
	b.mu.Lock()
	ps := make([]*Pending, 0, len(b.pending))
	for id, p := range b.pending {
		ps = append(ps, p)
		delete(b.pending, id)
	}
	b.mu.Unlock()
	for _, p := range ps {
		p.ch <- Resolution{ID: p.ID, By: by, Decision: d}
	}
}

// Close stops accepting holds and hands open prompts back to the agent
// (shutdown): the agent's own permission prompt decides instead.
func (b *Broker) Close() {
	b.mu.Lock()
	b.closed = true
	b.mu.Unlock()
	b.releaseAll("daemon_stopping", event.DeferredToAgent)
}

// SetTimeout changes the pause timeout for future prompts.
func (b *Broker) SetTimeout(d time.Duration, stop bool) {
	b.mu.Lock()
	b.Timeout, b.TimeoutStop = d, stop
	b.mu.Unlock()
}

// UIClients counts connected clients that can answer prompts.
func (b *Broker) UIClients() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for _, s := range b.subs {
		if s.ui {
			n++
		}
	}
	return n
}

// UIConnected reports whether any client that can answer prompts is connected.
func (b *Broker) UIConnected() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.uiConnectedLocked()
}

// PendingList returns current pending prompts.
func (b *Broker) PendingList() []*Pending {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]*Pending, 0, len(b.pending))
	for _, p := range b.pending {
		out = append(out, p)
	}
	return out
}

// Hold implements pipeline.Decider. It blocks until a UI answers, the
// timeout passes, or (immediately) when no UI is connected — then the
// decision is deferred to the agent's own permission prompt.
func (b *Broker) Hold(ev *event.Event, hits []event.RuleHit) (event.Decision, float64, string) {
	r := b.hold(ev, hits)
	return r.Decision, r.WaitMS, r.By
}

func (b *Broker) hold(ev *event.Event, hits []event.RuleHit) Resolution {
	start := b.now()
	b.mu.Lock()
	timeout, stopOnTimeout := b.Timeout, b.TimeoutStop
	ui, closed, full := b.uiConnectedLocked(), b.closed, len(b.pending) >= b.MaxPending
	b.mu.Unlock()
	switch {
	case closed:
		return Resolution{By: "daemon_stopping", Decision: event.DeferredToAgent}
	case !ui:
		return Resolution{By: "no_ui", Decision: event.DeferredToAgent}
	case full:
		return Resolution{By: "too_many_pending", Decision: event.DeferredToAgent}
	}
	p := &Pending{ID: event.NewID(), EventID: ev.ID, Agent: ev.Agent.Name, Session: ev.SessionID, Workspace: ev.Workspace,
		Action: string(ev.ActionType), Tool: ev.Tool, Target: ev.Target, Created: start, Deadline: start.Add(timeout),
		TimeoutAction: map[bool]string{true: "stop", false: "allow"}[stopOnTimeout], ch: make(chan Resolution, 1)}
	for _, h := range hits {
		if h.Severity != event.Pause || h.Mode != "enforce" {
			continue
		}
		d := ""
		if b.Describe != nil {
			d = b.Describe(h.ID)
		}
		p.Rules = append(p.Rules, HitView{ID: h.ID, Description: d, Explain: h.Explain, Severity: string(h.Severity)})
	}
	b.mu.Lock()
	b.pending[p.ID] = p
	b.mu.Unlock()
	b.publish(Msg{Type: "pending", Pending: p})

	t := time.NewTimer(timeout)
	defer t.Stop()
	var r Resolution
	select {
	case r = <-p.ch:
	case <-t.C:
		// Claim the prompt under the lock. If a user answer (or a release)
		// got there first, honour it: it was already reported as decided.
		b.mu.Lock()
		_, mine := b.pending[p.ID]
		delete(b.pending, p.ID)
		b.mu.Unlock()
		if mine {
			r = Resolution{ID: p.ID, By: "timeout", Choice: Stop, Decision: event.AutoStopped}
			if !stopOnTimeout {
				r.Choice, r.Decision = AllowOnce, event.AutoAllowed
			}
		} else {
			r = <-p.ch
		}
	}
	r.WaitMS = float64(b.now().Sub(start).Microseconds()) / 1000
	b.publish(Msg{Type: "resolved", Resolved: &r})
	return r
}

var (
	ErrUnknown = errors.New("no such pending decision (already answered or timed out)")
	ErrChoice  = errors.New("choice must be allow_once, always_allow or stop")
)

// Resolve answers a pending prompt. For always_allow, scope is "target"
// (this exact action) or "workspace" (this rule anywhere in the workspace).
func (b *Broker) Resolve(id string, c Choice, scope, by string) error {
	switch c {
	case AllowOnce, AlwaysAllow, Stop:
	default:
		return ErrChoice
	}
	b.mu.Lock()
	p, ok := b.pending[id]
	if ok {
		delete(b.pending, id)
	}
	b.mu.Unlock()
	if !ok {
		return ErrUnknown
	}
	r := Resolution{ID: id, Choice: c, By: "user", Decision: event.UserAllowed}
	if by != "" {
		r.By = by
	}
	if c == Stop {
		r.Decision = event.UserStopped
	}
	var saveErr error
	if c == AlwaysAllow {
		// A workspace-wide exception needs a workspace: outside a repository
		// it would match the rule everywhere, so narrow it to this action.
		if scope != "workspace" || p.Workspace == "" {
			scope = "target"
		}
		r.Scope = scope
		if b.Allow != nil {
			for _, h := range p.Rules {
				e := Entry{RuleID: h.ID, Workspace: p.Workspace}
				if scope == "target" {
					e.Target = p.Target
				}
				if err := b.Allow.Add(e); err != nil && saveErr == nil {
					saveErr = err
				}
			}
		}
		if saveErr != nil {
			// The action is still allowed this once; only the remembering failed.
			r.Choice = AllowOnce
		}
	}
	p.ch <- r
	if saveErr != nil {
		return fmt.Errorf("allowed once, but the exception could not be saved: %w", saveErr)
	}
	return nil
}
