package daemon

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/agentv-dev/agentv-shield/daemon/broker"
	"github.com/agentv-dev/agentv-shield/daemon/config"
	"github.com/agentv-dev/agentv-shield/daemon/pipeline"
	"github.com/agentv-dev/agentv-shield/daemon/server"
	"github.com/agentv-dev/agentv-shield/event"
	"github.com/agentv-dev/agentv-shield/supply"
	"github.com/agentv-dev/agentv-shield/team"
)

// control applies settings changes from the tray app and persists them.
type control struct {
	mu     sync.Mutex
	dir    string
	cfg    *config.Config
	pl     *pipeline.Pipeline
	broker *broker.Broker
	obs    *NetObserver // nil when the gateway is off
	sup    *supply.Checker
	// org is the organisation policy in force (nil when not enrolled).
	org *team.Policy
}

// modes returns the effective rule modes: local, overlaid by the org's.
func (c *control) modes(local map[string]string) map[string]string {
	return team.MergeModes(local, c.org)
}

// trusted returns the local trusted domains plus the organisation's.
func (c *control) trusted() []string {
	out := append([]string{}, c.cfg.TrustedDomains...)
	if c.org != nil {
		if d, err := cleanDomains(c.org.TrustedDomains); err == nil {
			out = append(out, d...)
		}
	}
	return out
}

// Managed reports whether the organisation policy sets a rule's mode.
func (c *control) Managed(id string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.org != nil && c.org.Rules[id] != ""
}

// ApplyOrgPolicy installs a verified organisation policy.
func (c *control) ApplyOrgPolicy(p *team.Policy) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	prev := c.org
	c.org = p
	eng, err := LoadEngine(c.dir, c.modes(c.cfg.RuleModes))
	if err != nil {
		c.org = prev
		return err
	}
	c.pl.SetEngine(eng)
	c.pl.Warm()
	if c.obs != nil {
		c.obs.SetTrusted(c.trusted())
	}
	if p == nil && prev != nil {
		c.pl.Process(pipeline.Capture{Layer: event.LayerDaemon, Agent: event.Agent{Name: "agentv", DetectedBy: "self"}, Action: event.ToolOther, Tool: "agentvd",
			Target: "organisation policy removed (device left its organisation)", Phase: "meta"})
	}
	if p != nil {
		c.pl.Process(pipeline.Capture{Layer: event.LayerDaemon, Agent: event.Agent{Name: "agentv", DetectedBy: "self"}, Action: event.ToolOther, Tool: "agentvd",
			Target: fmt.Sprintf("organisation policy version %d applied", p.Version), Phase: "meta",
			Details: map[string]any{"policy_version": p.Version, "rules": len(p.Rules), "trusted_domains": len(p.TrustedDomains), "upload_content": p.UploadContent}})
	}
	return nil
}

var hostRe = regexp.MustCompile(`^(\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)

func cleanDomains(in []string) ([]string, error) {
	seen := map[string]bool{}
	out := []string{}
	for _, d := range in {
		d = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
		d = strings.TrimPrefix(d, "*.")
		if d == "" || seen[d] {
			continue
		}
		if len(d) > 253 || !hostRe.MatchString(d) || !strings.Contains(d, ".") {
			return nil, fmt.Errorf("%q is not a domain name", d)
		}
		seen[d] = true
		out = append(out, d)
	}
	sort.Strings(out)
	return out, nil
}

func (c *control) retention() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cfg.Retention()
}

func (c *control) Settings() server.Settings {
	c.mu.Lock()
	defer c.mu.Unlock()
	modes := map[string]string{}
	for _, r := range c.pl.Engine().Rules() {
		modes[r.ID] = r.Mode
	}
	action := c.cfg.PauseTimeoutAction
	if action == "" {
		action = "stop"
	}
	lookups := c.cfg.SupplyLookups()
	return server.Settings{
		TrustedDomains: append([]string{}, c.cfg.TrustedDomains...), GatewayBypass: append([]string{}, c.cfg.GatewayBypass...),
		PauseTimeoutSec: c.cfg.PauseTimeout(), PauseTimeoutAction: action, RuleModes: modes, DataDir: c.dir,
		ContentStored: "Metadata only. Prompt text is not stored (length only); file edits are stored as sizes and line counts, not content; commands, paths and URLs are stored with secrets redacted, encrypted at rest. Request bodies, web pages, file contents and MCP results are scanned in memory and not stored.",
		TeamConnected: teamConnected(c.dir), HookTimeoutSec: c.cfg.HookTimeoutSec, RetentionDays: c.cfg.Retention(),
		SupplyLookups: &lookups,
	}
}

func (c *control) SetSettings(s server.Settings) error {
	trusted, err := cleanDomains(s.TrustedDomains)
	if err != nil {
		return err
	}
	bypass, err := cleanDomains(s.GatewayBypass)
	if err != nil {
		return err
	}
	if s.PauseTimeoutSec < 5 || s.PauseTimeoutSec > 600 {
		return fmt.Errorf("pause timeout must be 5–600 seconds")
	}
	if s.PauseTimeoutAction != "stop" && s.PauseTimeoutAction != "allow" {
		return fmt.Errorf("pause timeout action must be stop or allow")
	}
	if s.RetentionDays == 0 {
		s.RetentionDays = c.retention()
	}
	if s.RetentionDays < 1 || s.RetentionDays > 3650 {
		return fmt.Errorf("keep events for 1–3650 days")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	next := *c.cfg
	next.TrustedDomains, next.GatewayBypass, next.PauseTimeoutSec, next.PauseTimeoutAction = trusted, bypass, s.PauseTimeoutSec, s.PauseTimeoutAction
	next.RetentionDays = s.RetentionDays
	if s.SupplyLookups != nil {
		v := *s.SupplyLookups
		next.SupplyChainLookups = &v
	}
	if err := config.Save(c.dir, &next); err != nil {
		return err
	}
	*c.cfg = next
	if c.sup != nil {
		c.sup.SetLookups(next.SupplyLookups())
	}
	c.broker.SetTimeout(time.Duration(next.PauseTimeoutSec)*time.Second, next.PauseTimeoutAction != "allow")
	if c.obs != nil {
		c.obs.SetTrusted(c.trusted())
		c.obs.SetBypass(bypass)
	}
	return nil
}

func (c *control) SetRuleMode(id, mode string) error { return c.SetRuleModes([]string{id}, mode) }

// SetRuleModes changes several rules in one step: all of them or none.
func (c *control) SetRuleModes(ids []string, mode string) error {
	if mode != "watch" && mode != "enforce" {
		return fmt.Errorf("mode must be watch or enforce")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	known := map[string]bool{}
	for _, r := range c.pl.Engine().Rules() {
		known[r.ID] = true
	}
	modes := map[string]string{}
	for k, v := range c.cfg.RuleModes {
		modes[k] = v
	}
	for _, id := range ids {
		if c.org != nil && c.org.Rules[id] != "" {
			return fmt.Errorf("rule %s is set by your organisation's policy", id)
		}
		if !known[id] {
			return fmt.Errorf("unknown rule %q", id)
		}
		modes[id] = mode
	}
	eng, err := LoadEngine(c.dir, c.modes(modes))
	if err != nil {
		return err
	}
	next := *c.cfg
	next.RuleModes = modes
	if err := config.Save(c.dir, &next); err != nil {
		return err
	}
	*c.cfg = next
	c.pl.SetEngine(eng)
	c.pl.Warm()
	return nil
}

func teamConnected(dir string) bool {
	st, err := team.Load(dir)
	return err == nil && st != nil && !st.Revoked
}
