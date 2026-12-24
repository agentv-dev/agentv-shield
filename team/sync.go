package team

import (
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/agentv-dev/agentv-shield/event"
)

// UploadEvent is the metadata sent for one event. Paths under the user's
// home folder are shown as ~; the workspace is reduced to its folder name.
type UploadEvent struct {
	ID         string         `json:"id"`
	Timestamp  time.Time      `json:"ts"`
	Agent      string         `json:"agent"`
	AgentVer   string         `json:"agent_version,omitempty"`
	Model      string         `json:"model,omitempty"`
	SessionID  string         `json:"session_id,omitempty"`
	Repo       string         `json:"repo,omitempty"`
	Layer      string         `json:"layer"`
	Action     string         `json:"action_type"`
	Tool       string         `json:"tool,omitempty"`
	Target     string         `json:"target"`
	Severity   string         `json:"severity"`
	RuleIDs    []string       `json:"rule_ids,omitempty"`
	Decision   string         `json:"decision"`
	TokensIn   int64          `json:"tokens_in,omitempty"`
	TokensOut  int64          `json:"tokens_out,omitempty"`
	CostUSD    float64        `json:"cost_usd,omitempty"`
	Redactions map[string]int `json:"redactions,omitempty"`
	Details    map[string]any `json:"details,omitempty"`
}

// MaxTarget caps an uploaded target.
const MaxTarget = 1024

// ToUpload maps a stored event to its upload form.
func ToUpload(e *event.Event, home string, content bool) UploadEvent {
	u := UploadEvent{ID: e.ID, Timestamp: e.Timestamp.UTC(), Agent: e.Agent.Name, AgentVer: e.Agent.Version, Model: e.Model, SessionID: e.SessionID,
		Layer: string(e.Layer), Action: string(e.ActionType), Tool: e.Tool, Target: homeTilde(e.Target, home), Severity: string(e.Severity),
		RuleIDs: e.RuleIDs, Decision: string(e.Decision), TokensIn: e.TokensIn, TokensOut: e.TokensOut, CostUSD: e.CostUSD, Redactions: e.Redactions}
	if e.Workspace != "" {
		u.Repo = filepath.Base(filepath.Clean(e.Workspace))
	}
	if len(u.Target) > MaxTarget {
		u.Target = u.Target[:MaxTarget] + "…"
	}
	if content {
		u.Details = e.Details
	}
	return u
}

func homeTilde(s, home string) string {
	if home == "" || len(home) < 4 {
		return s
	}
	re := homeRe(home)
	return re.ReplaceAllString(s, "~")
}

// homeRe matches the home folder with either kind of slash, ignoring case.
func homeRe(home string) *regexp.Regexp {
	parts := strings.Split(strings.ReplaceAll(home, `\`, "/"), "/")
	for i, p := range parts {
		parts[i] = regexp.QuoteMeta(p)
	}
	return regexp.MustCompile("(?i)" + strings.Join(parts, `[/\\]+`))
}

// Source is the event store as the syncer needs it.
type Source interface {
	After(seq int64, limit int) ([]event.Event, int64, error)
}

// Syncer uploads new events and pulls policy while the device is enrolled.
type Syncer struct {
	Dir      string
	Store    Source
	Info     DeviceInfo
	Home     string
	Interval time.Duration
	// Apply installs a verified organisation policy (nil = none).
	Apply  func(*Policy) error
	Client func(st *State, token string) *Client
	// Managed is true while an organisation policy is installed; set it at
	// start-up when one was loaded. After `team leave` the next sync drops it.
	Managed bool

	mu   sync.Mutex
	kick chan struct{}
}

// Kick asks for a sync now (e.g. after `team join`).
func (s *Syncer) Kick() {
	s.init()
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

func (s *Syncer) init() {
	s.mu.Lock()
	if s.kick == nil {
		s.kick = make(chan struct{}, 1)
	}
	s.mu.Unlock()
}

// Run syncs every Interval until ctx ends.
func (s *Syncer) Run(ctx context.Context) {
	s.init()
	if s.Interval <= 0 {
		s.Interval = 30 * time.Second
	}
	t := time.NewTimer(2 * time.Second)
	defer t.Stop()
	fails := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.kick:
		}
		err := s.Once(ctx)
		next := s.Interval
		if err != nil && !errors.Is(err, ErrRevoked) {
			fails++
			next = min(s.Interval*time.Duration(1<<min(fails, 4)), 15*time.Minute)
			slog.Warn("team sync failed", "err", err, "retry_in", next)
		} else {
			fails = 0
		}
		if !t.Stop() {
			select {
			case <-t.C:
			default:
			}
		}
		t.Reset(next)
	}
}

// BatchSize and MaxBatches bound one sync round.
const (
	BatchSize  = 500
	MaxBatches = 20
)

// Once performs one sync round: upload new events (or a heartbeat), then
// fetch and apply a newer policy.
func (s *Syncer) Once(ctx context.Context) error {
	st, err := Load(s.Dir)
	if err == nil && st == nil && s.Managed && s.Apply != nil {
		// The device left its organisation: its rules stop applying now.
		if err := s.Apply(nil); err != nil {
			return err
		}
		s.Managed = false
	}
	if err != nil || st == nil || st.Revoked {
		return err
	}
	tok, err := DeviceToken(s.Dir)
	if err != nil {
		return err
	}
	c := s.client(st, tok)
	pol, _ := LoadPolicy(s.Dir, st)
	content := pol != nil && pol.UploadContent
	var resp *UploadResponse
	for i := 0; i < MaxBatches; i++ {
		evs, last, err := s.Store.After(st.Cursor, BatchSize)
		if err != nil {
			return s.fail(st, err)
		}
		if len(evs) == 0 && i > 0 {
			break
		}
		up := make([]UploadEvent, len(evs))
		for j := range evs {
			up[j] = ToUpload(&evs[j], s.Home, content)
		}
		resp, err = c.Upload(ctx, s.Info, up)
		if err != nil {
			return s.fail(st, err)
		}
		st.Cursor = last
		st.Uploaded += int64(len(evs))
		if err := Save(s.Dir, st); err != nil {
			return err
		}
		if len(evs) < BatchSize {
			break
		}
	}
	if resp != nil && resp.PolicyVersion > st.PolicyVersion {
		sp, err := c.Policy(ctx)
		if err != nil {
			return s.fail(st, err)
		}
		p, err := Verify(sp, st.PolicyKey, st.OrgID)
		if err != nil {
			return s.fail(st, err)
		}
		if p.Version <= st.PolicyVersion {
			return s.fail(st, errors.New("dashboard sent an older policy than the one in force (ignored)"))
		}
		if err := savePolicy(s.Dir, sp); err != nil {
			return err
		}
		if s.Apply != nil {
			if err := s.Apply(p); err != nil {
				return s.fail(st, err)
			}
			s.Managed = true
		}
		st.PolicyVersion = p.Version
		slog.Info("organisation policy applied", "version", p.Version, "rules", len(p.Rules))
	}
	st.LastSync, st.LastError = time.Now().UTC(), ""
	return Save(s.Dir, st)
}

func (s *Syncer) client(st *State, tok string) *Client {
	if s.Client != nil {
		return s.Client(st, tok)
	}
	return &Client{Base: st.URL, Token: tok}
}

func (s *Syncer) fail(st *State, err error) error {
	st.LastError = err.Error()
	if errors.Is(err, ErrRevoked) {
		st.Revoked = true
	}
	_ = Save(s.Dir, st)
	return err
}
