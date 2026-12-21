package daemon

import (
	"strings"
	"sync"
	"testing"

	"github.com/agentv-dev/agentv-shield/daemon/pipeline"
	"github.com/agentv-dev/agentv-shield/event"
	"github.com/agentv-dev/agentv-shield/proxy/gateway"
	"github.com/agentv-dev/agentv-shield/proxy/llm"
	"github.com/agentv-dev/agentv-shield/rules/engine"
	"github.com/agentv-dev/agentv-shield/rules/pack"
)

type memHosts struct {
	mu sync.Mutex
	m  map[string]bool
}

func (h *memHosts) HostKey(s string) string { return "k:" + strings.ToLower(s) }
func (h *memHosts) SeenHosts() (map[string]bool, error) {
	return map[string]bool{"k:registry.npmjs.org": true}, nil
}
func (h *memHosts) AddSeenHost(k string) error { h.mu.Lock(); h.m[k] = true; h.mu.Unlock(); return nil }

type sink struct{ evs []*event.Event }

func (s *sink) Enqueue(e *event.Event) bool { s.evs = append(s.evs, e); return true }

func newObs(t *testing.T) (*NetObserver, *sink) {
	env := engine.Env{Home: "/home/dev", Tmp: "/tmp", OS: "linux", ShieldDir: "/home/dev/.agentv"}
	eng, err := engine.Load(pack.FS, env, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &sink{}
	return NewNetObserver(pipeline.New(eng, env, s, nil, "dev", "u"), &memHosts{m: map[string]bool{}}), s
}

func has(ids []string, id string) bool {
	for _, x := range ids {
		if x == id {
			return true
		}
	}
	return false
}

func TestLLMRecordCostAndSecretDedupe(t *testing.T) {
	o, s := newObs(t)
	secret := "ghp_" + strings.Repeat("aB3dE5fG7h", 3) + "aB3dE5" // 36 chars after prefix
	rec := func() *gateway.Record {
		return &gateway.Record{Kind: "llm", Agent: "claude-code", Host: "api.anthropic.com", Port: "443", Method: "POST", Path: "/v1/messages", Status: 200,
			Inspected: true, Endpoint: llm.Endpoint{Provider: "anthropic", API: llm.APIAnthropic},
			Req:  llm.Request{Model: "claude-opus-5-5", Stream: true, Messages: 3, SessionID: "3f2504e0-4f89-11d3-9a0c-0305e82c3301"},
			Res:  llm.Result{Model: "claude-opus-5-5", HaveUsage: true, Usage: llm.Usage{Input: 100, Output: 50, CacheRead: 1000}},
			Cost: llm.PriceCall("anthropic", "claude-opus-5-5", llm.Usage{Input: 100, Output: 50, CacheRead: 1000}),
			Scan: `{"messages":[{"role":"user","content":"token ` + secret + `"}]}`}
	}
	o.OnRecord(rec())
	o.OnRecord(rec()) // same secret again in the next turn's history
	if len(s.evs) != 2 {
		t.Fatalf("%d events", len(s.evs))
	}
	e1, e2 := s.evs[0], s.evs[1]
	if e1.ActionType != event.LLMCall || e1.TokensIn != 1100 || e1.TokensOut != 50 || e1.CostUSD <= 0 || e1.SessionID == "" || e1.Agent.Name != "claude-code" {
		t.Fatalf("e1: %+v", e1)
	}
	if !has(e1.RuleIDs, "secrets.egress_llm") || e1.Severity != event.Warn {
		t.Fatalf("first send not flagged: %v %v", e1.RuleIDs, e1.Details["secrets_sent"])
	}
	if has(e2.RuleIDs, "secrets.egress_llm") {
		t.Fatalf("repeat of the same secret to the same host flagged again")
	}
	if e1.Redactions["github-token"] == 0 || len(e1.Fingerprints) == 0 {
		t.Fatalf("redaction counts/fingerprints missing: %v %v", e1.Redactions, e1.Fingerprints)
	}
	for _, e := range s.evs {
		for _, v := range e.Details {
			if strings.Contains(strings.ToLower(toString(v)), strings.ToLower(secret)) {
				t.Fatal("secret stored in details")
			}
		}
	}
}

func toString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []any:
		var b strings.Builder
		for _, y := range x {
			b.WriteString(toString(y))
		}
		return b.String()
	}
	return ""
}

func TestTunnelFirstSeenAndPaste(t *testing.T) {
	o, s := newObs(t)
	o.OnRecord(&gateway.Record{Kind: "tunnel", Host: "0x0.st", Port: "443", BytesUp: 40000, MetadataReason: "not an inspected host"})
	o.OnRecord(&gateway.Record{Kind: "tunnel", Host: "registry.npmjs.org", Port: "443", BytesUp: 900000})
	o.OnRecord(&gateway.Record{Kind: "tunnel", Host: "drop.new-host.example", Port: "443", BytesUp: 3 << 20})
	o.OnRecord(&gateway.Record{Kind: "tunnel", Host: "drop.new-host.example", Port: "443", BytesUp: 3 << 20})
	if len(s.evs) != 4 {
		t.Fatalf("%d", len(s.evs))
	}
	if !has(s.evs[0].RuleIDs, "exfil.paste_site_upload") || s.evs[0].CaptureConfidence != "metadata_only" || s.evs[0].Agent.Name != "unattributed" {
		t.Fatalf("paste: %+v", s.evs[0])
	}
	if len(s.evs[1].RuleIDs) != 0 || s.evs[1].Details["first_seen"] != false {
		t.Fatalf("npm: %v %v", s.evs[1].RuleIDs, s.evs[1].Details)
	}
	if !has(s.evs[2].RuleIDs, "exfil.unknown_domain_upload") {
		t.Fatalf("new host upload not flagged: %v", s.evs[2].Details)
	}
	if has(s.evs[3].RuleIDs, "exfil.unknown_domain_upload") {
		t.Fatal("second upload to the same host is no longer first-seen")
	}
}

func TestProviderNonModelCallIsNetRequest(t *testing.T) {
	o, s := newObs(t)
	o.OnRecord(&gateway.Record{Kind: "llm", Agent: "claude-code", Host: "api.anthropic.com", Port: "443", Method: "GET", Path: "/api/claude_cli/bootstrap",
		Status: 200, Inspected: true, Endpoint: llm.Endpoint{Provider: "anthropic"}})
	if e := s.evs[0]; e.ActionType != event.NetRequest || e.Details["provider"] != "anthropic" || e.Model != "" {
		t.Fatalf("%+v", e)
	}
}
