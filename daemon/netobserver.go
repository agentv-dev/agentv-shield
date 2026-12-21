package daemon

import (
	"log/slog"
	"sort"
	"strings"
	"sync"

	"github.com/agentv-dev/agentv-shield/daemon/pipeline"
	"github.com/agentv-dev/agentv-shield/event"
	"github.com/agentv-dev/agentv-shield/proxy/ca"
	"github.com/agentv-dev/agentv-shield/proxy/gateway"
	"github.com/agentv-dev/agentv-shield/proxy/llm"
	"github.com/agentv-dev/agentv-shield/proxy/netcat"
	"github.com/agentv-dev/agentv-shield/rules/secrets"
)

// HostStore persists first-seen hosts as keyed hashes.
type HostStore interface {
	HostKey(host string) string
	SeenHosts() (map[string]bool, error)
	AddSeenHost(h string) error
}

// NetObserver turns gateway records into pipeline captures.
type NetObserver struct {
	Pipeline *pipeline.Pipeline
	Hosts    HostStore

	mu   sync.Mutex
	seen map[string]bool
	// sent remembers (host, secret fingerprint) pairs already reported, so a
	// secret that stays in an agent's conversation history is flagged once
	// per destination, not on every turn.
	sent  map[string]bool
	order []string

	trusted []string
	bypass  []string
}

// SetTrusted sets domains treated as known destinations.
func (o *NetObserver) SetTrusted(d []string) {
	o.mu.Lock()
	o.trusted = append([]string(nil), d...)
	o.mu.Unlock()
}

// SetBypass sets domains never TLS-inspected.
func (o *NetObserver) SetBypass(d []string) {
	o.mu.Lock()
	o.bypass = append([]string(nil), d...)
	o.mu.Unlock()
}

// Inspect is the gateway's per-host inspection policy.
func (o *NetObserver) Inspect(host string) bool {
	o.mu.Lock()
	b := o.bypass
	o.mu.Unlock()
	return !ca.Within(host, b)
}

const maxSent = 4096

// NewNetObserver loads the seen-host set.
func NewNetObserver(pl *pipeline.Pipeline, hs HostStore) *NetObserver {
	o := &NetObserver{Pipeline: pl, Hosts: hs, sent: map[string]bool{}, seen: map[string]bool{}}
	if hs != nil {
		if m, err := hs.SeenHosts(); err == nil {
			o.seen = m
		} else {
			slog.Warn("loading seen hosts", "err", err)
		}
	}
	return o
}

// firstSeen records host and reports whether this device had never
// contacted it before.
func (o *NetObserver) firstSeen(host string) bool {
	if host == "" || o.Hosts == nil {
		return false
	}
	k := o.Hosts.HostKey(host)
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.seen[k] {
		return false
	}
	o.seen[k] = true
	if err := o.Hosts.AddSeenHost(k); err != nil {
		slog.Warn("saving seen host", "err", err)
	}
	return true
}

// newSecrets splits findings into those not yet reported for this host.
func (o *NetObserver) newSecrets(host string, fs []secrets.Finding) (newDet []string, counts map[string]int, fps []string) {
	counts = map[string]int{}
	seenDet := map[string]bool{}
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, f := range fs {
		counts[f.Detector]++
		fps = append(fps, f.Fingerprint)
		k := host + "|" + f.Fingerprint
		if o.sent[k] {
			continue
		}
		o.sent[k] = true
		o.order = append(o.order, k)
		if len(o.order) > maxSent {
			delete(o.sent, o.order[0])
			o.order = o.order[1:]
		}
		if !seenDet[f.Detector] {
			seenDet[f.Detector] = true
			newDet = append(newDet, f.Detector)
		}
	}
	sort.Strings(newDet)
	return
}

func anyList(ss []string) []any {
	out := make([]any, 0, len(ss))
	for _, s := range ss {
		out = append(out, s)
	}
	return out
}

// OnRecord is the gateway callback.
func (o *NetObserver) OnRecord(r *gateway.Record) {
	var findings []secrets.Finding
	if r.Scan != "" {
		_, findings = secrets.Redact(r.Scan)
	}
	r.Scan = ""
	newDet, counts, fps := o.newSecrets(r.Host, findings)

	cat := netcat.PathCategory(r.Host, r.Path)
	o.mu.Lock()
	trusted := ca.Within(r.Host, o.trusted)
	o.mu.Unlock()
	if trusted {
		cat = netcat.Known
	}
	details := map[string]any{
		"host":          r.Host,
		"port":          r.Port,
		"kind":          r.Kind,
		"category":      cat,
		"first_seen":    o.firstSeen(r.Host),
		"inspected":     r.Inspected,
		"bytes_up":      r.BytesUp,
		"bytes_down":    r.BytesDown,
		"duration_ms":   float64(r.Duration.Microseconds()) / 1000,
		"secrets_sent":  anyList(newDet),
		"secrets_total": len(findings),
	}
	if trusted {
		details["trusted"] = true
	}
	if r.Method != "" {
		details["method"], details["path"], details["status"] = r.Method, r.Path, r.Status
		details["ttfb_ms"] = float64(r.TTFB.Microseconds()) / 1000
		details["overhead_ms"] = r.OverheadMS
	}
	if len(r.QueryKeys) > 0 {
		details["query_keys"] = anyList(r.QueryKeys)
	}
	if r.MetadataReason != "" {
		details["metadata_reason"] = r.MetadataReason
	}
	if r.TLSFailed {
		details["tls_inspection_failed"] = true
	}
	if r.Truncated {
		details["body_truncated"] = true
	}
	if r.Err != "" {
		details["error"] = r.Err
	}

	c := pipeline.Capture{
		Layer:             event.LayerProxy,
		Agent:             event.Agent{Name: r.Agent, DetectedBy: "proxy-credentials"},
		Action:            event.NetRequest,
		Tool:              r.Kind,
		Target:            r.Host + r.Path,
		Details:           details,
		Phase:             "meta",
		SessionID:         r.Session,
		ExtraRedactions:   counts,
		ExtraFingerprints: fps,
	}
	if r.Agent == "" {
		c.Agent = event.Agent{Name: "unattributed", DetectedBy: "proxy"}
	}
	if r.Kind == "tunnel" {
		c.Confidence = "metadata_only"
		c.Target = r.Host + ":" + r.Port
	}
	if r.Kind == "llm" {
		details["provider"], details["api"] = r.Endpoint.Provider, string(r.Endpoint.API)
	}
	if r.Kind == "llm" && (isModelCall(r.Endpoint.API) || r.Res.HaveUsage) {
		model := r.Res.Model
		if model == "" {
			model = r.Req.Model
		}
		c.Action, c.Tool, c.Model = event.LLMCall, r.Endpoint.Provider, model
		if r.Req.SessionID != "" {
			c.SessionID = r.Req.SessionID
		}
		c.TokensIn, c.TokensOut = r.Res.Usage.PromptTokens(), r.Res.Usage.Output
		if r.Cost.Known {
			c.CostUSD = r.Cost.USD
		}
		details["stream"], details["messages"], details["tools_declared"] = r.Req.Stream, r.Req.Messages, len(r.Req.Tools)
		if r.Req.Model != "" && r.Res.Model != "" && !strings.EqualFold(r.Req.Model, r.Res.Model) {
			details["requested_model"] = r.Req.Model
		}
		if r.Req.MaxTokens > 0 {
			details["max_tokens"] = r.Req.MaxTokens
		}
		if r.Req.Speed != "" {
			details["speed"] = r.Req.Speed
		}
		if r.Req.Stream && r.Endpoint.API == "openai.chat" && !r.Req.IncludeUsage && !r.Res.HaveUsage {
			details["usage_note"] = "streaming request without stream_options.include_usage: the provider sent no token counts"
		}
		if len(r.Res.ToolCalls) > 0 {
			details["tool_calls"] = anyList(r.Res.ToolCalls)
		}
		if r.Res.StopReason != "" {
			details["stop_reason"] = r.Res.StopReason
		}
		if r.Res.Error != "" {
			details["api_error"] = r.Res.Error
		}
		if r.Res.HaveUsage {
			u := r.Res.Usage
			details["usage"] = map[string]any{"input": u.Input, "output": u.Output, "cache_read": u.CacheRead, "cache_write": u.CacheWrite,
				"cache_write_1h": u.CacheWrite1h, "reasoning": u.Reasoning}
		}
		if r.Res.HaveUsage {
			details["cost"] = map[string]any{"usd": r.Cost.USD, "known": r.Cost.Known, "basis": r.Cost.Basis, "note": r.Cost.Note,
				"price_id": r.Cost.PriceID, "price_version": r.Cost.Version}
		} else {
			details["cost"] = map[string]any{"usd": 0, "known": false, "basis": "no_usage",
				"note": "the provider reported no token usage for this call (error, cancelled, or usage not requested)"}
		}
	}
	o.Pipeline.Process(c)
}

// isModelCall reports whether an endpoint generates model output. Other
// requests to provider hosts (client bootstrap, telemetry, plugin lists,
// token counting) are recorded as net_request, not llm_call.
func isModelCall(api llm.API) bool {
	switch api {
	case llm.APIAnthropic, llm.APIOpenAIChat, llm.APIOpenAIResponses, llm.APIGemini, llm.APIOllama:
		return true
	}
	return false
}
