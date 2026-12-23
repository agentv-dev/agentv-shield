package daemon

import (
	"testing"
	"time"

	"github.com/agentv-dev/agentv-shield/daemon/broker"
	"github.com/agentv-dev/agentv-shield/daemon/config"
	"github.com/agentv-dev/agentv-shield/daemon/pipeline"
	"github.com/agentv-dev/agentv-shield/daemon/server"
	"github.com/agentv-dev/agentv-shield/rules/cmdparse"
	"github.com/agentv-dev/agentv-shield/supply"
	"github.com/agentv-dev/agentv-shield/team"
)

func newControl(t *testing.T) *control {
	t.Helper()
	dir := t.TempDir()
	cfg, err := config.LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	eng, err := LoadEngine(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	pl := pipeline.New(eng, EngineEnv(dir), &sink{}, nil, "dev", "u")
	return &control{dir: dir, cfg: cfg, pl: pl, broker: broker.New(time.Minute, true, nil)}
}

func TestCleanDomains(t *testing.T) {
	got, err := cleanDomains([]string{" Example.COM. ", "*.corp.example", "example.com", ""})
	if err != nil || len(got) != 2 || got[0] != "corp.example" || got[1] != "example.com" {
		t.Fatalf("got %v, %v", got, err)
	}
	for _, bad := range []string{"localhost", "exa mple.com", "http://x.com", "a..b", "-x.com"} {
		if _, err := cleanDomains([]string{bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestSetSettingsValidatesAndPersists(t *testing.T) {
	c := newControl(t)
	base := c.Settings()
	for name, s := range map[string]server.Settings{
		"timeout too short": {PauseTimeoutSec: 2, PauseTimeoutAction: "stop"},
		"timeout too long":  {PauseTimeoutSec: 601, PauseTimeoutAction: "stop"},
		"bad action":        {PauseTimeoutSec: 30, PauseTimeoutAction: "ignore"},
		"bad domain":        {PauseTimeoutSec: 30, PauseTimeoutAction: "stop", TrustedDomains: []string{"not a domain"}},
	} {
		if err := c.SetSettings(s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if c.Settings().PauseTimeoutSec != base.PauseTimeoutSec {
		t.Fatal("a rejected change was applied")
	}
	ok := server.Settings{PauseTimeoutSec: 30, PauseTimeoutAction: "allow", TrustedDomains: []string{"Uploads.Example.com"}}
	if err := c.SetSettings(ok); err != nil {
		t.Fatal(err)
	}
	re, err := config.Load(c.dir)
	if err != nil {
		t.Fatal(err)
	}
	if re.PauseTimeoutSec != 30 || re.PauseTimeoutAction != "allow" || len(re.TrustedDomains) != 1 || re.TrustedDomains[0] != "uploads.example.com" {
		t.Fatalf("not persisted: %+v", re)
	}
}

func TestSetRuleMode(t *testing.T) {
	c := newControl(t)
	if err := c.SetRuleMode("rce.download_and_execute", "block"); err == nil {
		t.Error("bad mode accepted")
	}
	if err := c.SetRuleMode("no.such_rule", "enforce"); err == nil {
		t.Error("unknown rule accepted")
	}
	if err := c.SetRuleMode("rce.download_and_execute", "enforce"); err != nil {
		t.Fatal(err)
	}
	if c.Settings().RuleModes["rce.download_and_execute"] != "enforce" {
		t.Fatal("engine not reloaded")
	}
	re, _ := config.Load(c.dir)
	if re.RuleModes["rce.download_and_execute"] != "enforce" {
		t.Fatal("mode not persisted")
	}
}

func TestSupplyLookupsSetting(t *testing.T) {
	c := newControl(t)
	c.sup = supply.New(supply.Endpoints{}, "", true)
	if s := c.Settings(); s.SupplyLookups == nil || !*s.SupplyLookups {
		t.Fatal("lookups should default to on")
	}
	off := false
	if err := c.SetSettings(server.Settings{PauseTimeoutSec: 30, PauseTimeoutAction: "stop", SupplyLookups: &off}); err != nil {
		t.Fatal(err)
	}
	if re, _ := config.Load(c.dir); re.SupplyLookups() {
		t.Fatal("off not persisted")
	}
	r, _ := c.sup.Check(cmdparse.Parse("npm i expresss", "bash"), "", 0)
	if r[0]["status"] != "offline" {
		t.Fatalf("checker not switched to offline: %v", r[0])
	}
	// A client that does not send the field leaves it unchanged.
	if err := c.SetSettings(server.Settings{PauseTimeoutSec: 30, PauseTimeoutAction: "stop"}); err != nil {
		t.Fatal(err)
	}
	if re, _ := config.Load(c.dir); re.SupplyLookups() {
		t.Fatal("omitted field turned lookups back on")
	}
}

func TestSetRuleModesIsAllOrNothing(t *testing.T) {
	c := newControl(t)
	if err := c.SetRuleModes([]string{"rce.download_and_execute", "no.such_rule"}, "enforce"); err == nil {
		t.Fatal("unknown rule accepted")
	}
	if c.Settings().RuleModes["rce.download_and_execute"] != "watch" {
		t.Fatalf("half applied: %v", c.Settings().RuleModes)
	}
	if err := c.SetRuleModes([]string{"rce.download_and_execute", "self.tamper"}, "enforce"); err != nil {
		t.Fatal(err)
	}
	if m := c.Settings().RuleModes; m["rce.download_and_execute"] != "enforce" || m["self.tamper"] != "enforce" {
		t.Fatalf("not applied: %v", m)
	}
}

func TestOrgPolicyOverridesAndLocksRuleModes(t *testing.T) {
	c := newControl(t)
	const id = "rce.download_and_execute"
	mode := func() string {
		for _, r := range c.pl.Engine().Rules() {
			if r.ID == id {
				return r.Mode
			}
		}
		return ""
	}
	if err := c.SetRuleMode(id, "watch"); err != nil {
		t.Fatal(err)
	}
	if err := c.ApplyOrgPolicy(&team.Policy{Version: 1, Rules: map[string]string{id: "enforce"}, TrustedDomains: []string{"corp.example"}}); err != nil {
		t.Fatal(err)
	}
	if mode() != "enforce" || !c.Managed(id) {
		t.Fatalf("org mode not applied: %s", mode())
	}
	if err := c.SetRuleMode(id, "watch"); err == nil {
		t.Fatal("local change to an org-managed rule accepted")
	}
	if got := c.trusted(); len(got) != 1 || got[0] != "corp.example" {
		t.Fatalf("trusted %v", got)
	}
	// The local preference is kept underneath and returns without a policy.
	if err := c.ApplyOrgPolicy(nil); err != nil {
		t.Fatal(err)
	}
	if mode() != "watch" || c.Managed(id) {
		t.Fatalf("local mode not restored: %s", mode())
	}
}
