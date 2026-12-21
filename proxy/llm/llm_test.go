package llm

import (
	"encoding/json"
	"math"
	"os"
	"reflect"
	"testing"
)

func parseAll(t *testing.T, ep Endpoint, ct, file string, chunk int) Result {
	t.Helper()
	b, err := os.ReadFile("testdata/" + file)
	if err != nil {
		t.Fatal(err)
	}
	p := NewParser(ep, ct)
	for len(b) > 0 {
		n := chunk
		if n > len(b) || n <= 0 {
			n = len(b)
		}
		p.Feed(b[:n])
		b = b[n:]
	}
	return p.Close()
}

// Every fixture must parse identically however the stream is split.
func chunkings() []int { return []int{0, 1, 2, 3, 7, 64, 1000} }

func TestAnthropicStream(t *testing.T) {
	ep, _ := Detect("api.anthropic.com", "/v1/messages?beta=true")
	if ep.API != APIAnthropic {
		t.Fatalf("detect: %+v", ep)
	}
	for _, c := range chunkings() {
		r := parseAll(t, ep, "text/event-stream; charset=utf-8", "anthropic_stream.sse", c)
		want := Usage{Input: 25, Output: 89, CacheRead: 10000, CacheWrite: 2000, CacheWrite5m: 2000}
		if r.Model != "claude-opus-5-5" || r.Usage != want || r.StopReason != "tool_use" || !reflect.DeepEqual(r.ToolCalls, []string{"Bash"}) {
			t.Fatalf("chunk %d: %+v", c, r)
		}
	}
}

func TestOpenAIChatStream(t *testing.T) {
	ep, _ := Detect("api.openai.com", "/v1/chat/completions")
	for _, c := range chunkings() {
		r := parseAll(t, ep, "text/event-stream", "openai_chat_stream.sse", c)
		if r.Model != "gpt-4o-2024-08-06" || r.Usage.Input != 176 || r.Usage.CacheRead != 1024 || r.Usage.Output != 40 ||
			r.StopReason != "tool_calls" || !reflect.DeepEqual(r.ToolCalls, []string{"get_weather"}) {
			t.Fatalf("chunk %d: %+v", c, r)
		}
	}
}

func TestOpenAIResponsesStream(t *testing.T) {
	ep, _ := Detect("api.openai.com", "/v1/responses")
	if ep.API != APIOpenAIResponses {
		t.Fatalf("detect: %+v", ep)
	}
	for _, c := range chunkings() {
		r := parseAll(t, ep, "text/event-stream", "openai_responses_stream.sse", c)
		if r.Model != "gpt-5.4" || r.Usage.Input != 1000 || r.Usage.CacheRead != 4000 || r.Usage.Output != 300 || r.Usage.Reasoning != 200 ||
			!reflect.DeepEqual(r.ToolCalls, []string{"search_docs"}) || r.StopReason != "completed" {
			t.Fatalf("chunk %d: %+v", c, r)
		}
	}
}

func TestOllama(t *testing.T) {
	ep, ok := Detect("localhost:11434", "/api/chat")
	if !ok || ep.API != APIOllama {
		t.Fatalf("detect: %+v", ep)
	}
	r := parseAll(t, ep, "application/x-ndjson", "ollama_chat.ndjson", 5)
	if r.Usage.Input != 26 || r.Usage.Output != 290 || r.Model != "llama3.2" {
		t.Fatalf("%+v", r)
	}
	if c := PriceCall("ollama", r.Model, r.Usage); !c.Known || c.USD != 0 {
		t.Fatalf("%+v", c)
	}
}

func TestNonStreamingAnthropicAndError(t *testing.T) {
	ep, _ := Detect("api.anthropic.com", "/v1/messages")
	p := NewParser(ep, "application/json")
	p.Feed([]byte(`{"id":"msg_2","type":"message","model":"claude-haiku-5-5","stop_reason":"end_turn","content":[{"type":"tool_use","name":"Read"}],"usage":{"input_tokens":10,"output_tokens":5}}`))
	r := p.Close()
	if r.Model != "claude-haiku-5-5" || r.Usage.Output != 5 || r.ToolCalls[0] != "Read" {
		t.Fatalf("%+v", r)
	}
	p = NewParser(ep, "application/json")
	p.Feed([]byte(`{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}}`))
	if r := p.Close(); r.Error != "authentication_error" || r.HaveUsage {
		t.Fatalf("%+v", r)
	}
}

func near(a, b float64) bool { return math.Abs(a-b) < 1e-9 }

func TestPricing(t *testing.T) {
	// Opus 5.5: 25 in*$4 + 89 out*$20 + 10000 read*$0.20 + 2000 w5*$5
	u := Usage{Input: 25, Output: 89, CacheRead: 10000, CacheWrite: 2000, CacheWrite5m: 2000}
	c := PriceCall("anthropic", "claude-opus-5-5", u)
	want := (25*4.0 + 89*20.0 + 10000*0.20 + 2000*5.0) / 1e6
	if !c.Known || !near(c.USD, want) || c.Basis != "list" {
		t.Fatalf("opus: %+v want %v", c, want)
	}
	// Dated id resolves; Haiku 5.5 long-prompt tier.
	c = PriceCall("anthropic", "claude-haiku-5-5-20261001", Usage{Input: 150000, Output: 1000})
	if !c.Known || !near(c.USD, (150000*0.5+1000*2.5)/1e6) {
		t.Fatalf("haiku long: %+v", c)
	}
	// Fast mode + US geo.
	c = PriceCall("anthropic", "claude-opus-5-5", Usage{Input: 1000, Output: 1000, Speed: "fast", Geo: "us"})
	if !near(c.USD, (1000*8.0+1000*40.0)/1e6*1.1) {
		t.Fatalf("fast/us: %+v", c)
	}
	// OpenAI with cached prompt tokens.
	c = PriceCall("openai", "gpt-4o-2024-08-06", Usage{Input: 176, CacheRead: 1024, Output: 40})
	if !near(c.USD, (176*2.5+1024*1.25+40*10.0)/1e6) || c.PriceID != "gpt-4o" {
		t.Fatalf("gpt-4o: %+v", c)
	}
	// Copilot: tokens but no per-token price.
	if c := PriceCall("github-copilot", "gpt-4o", Usage{Input: 1}); c.Known || c.Basis != "subscription" {
		t.Fatalf("copilot: %+v", c)
	}
	if c := PriceCall("anthropic", "claude-unknown-9", Usage{Input: 1}); c.Known {
		t.Fatalf("unknown: %+v", c)
	}
	if PriceVersion() == "" {
		t.Fatal("price table did not load")
	}
}

func TestParseRequest(t *testing.T) {
	ep, _ := Detect("api.anthropic.com", "/v1/messages")
	r := ParseRequest(ep, []byte(`{"model":"claude-opus-5-5","stream":true,"max_tokens":32000,"system":[{"type":"text","text":"You are"}],
	  "messages":[{"role":"user","content":"hi"},{"role":"assistant","content":"x"}],"tools":[{"name":"Bash"},{"name":"Read"},{"type":"web_search_20260318","name":"web_search"}],
	  "metadata":{"user_id":"user_abc_account_123_session_3F2504E0-4F89-11D3-9A0C-0305E82C3301"},"thinking":{"type":"adaptive"}}`))
	if r.Model != "claude-opus-5-5" || !r.Stream || r.Messages != 2 || len(r.Tools) != 3 || r.SessionID != "3f2504e0-4f89-11d3-9a0c-0305e82c3301" || r.Thinking != "adaptive" || r.MaxTokens != 32000 {
		t.Fatalf("%+v", r)
	}
	ep, _ = Detect("myco.openai.azure.com", "/openai/deployments/prod-gpt4o/chat/completions?api-version=2024-10-21")
	if ep.Provider != "azure-openai" || ep.API != APIOpenAIChat || ep.Model != "prod-gpt4o" {
		t.Fatalf("azure: %+v", ep)
	}
	if _, ok := Detect("example.com", "/v1/messages"); ok {
		t.Fatal("non-LLM host detected as LLM")
	}
}

func TestSessionFromJSONUserID(t *testing.T) {
	ep, _ := Detect("api.anthropic.com", "/v1/messages")
	for _, uid := range []string{
		`{"device_id":"abc","account_uuid":"","session_id":"3F2504E0-4F89-11D3-9A0C-0305E82C3301"}`,
		`user_abc_account__session_3f2504e0-4f89-11d3-9a0c-0305e82c3301`,
		`session_id=3f2504e0-4f89-11d3-9a0c-0305e82c3301`,
	} {
		b, _ := json.Marshal(map[string]any{"model": "m", "metadata": map[string]any{"user_id": uid}})
		if r := ParseRequest(ep, b); r.SessionID != "3f2504e0-4f89-11d3-9a0c-0305e82c3301" {
			t.Errorf("%s -> %q", uid, r.SessionID)
		}
	}
	b, _ := json.Marshal(map[string]any{"model": "m", "metadata": map[string]any{"user_id": `{"session_id":"not-a-uuid"}`}})
	if r := ParseRequest(ep, b); r.SessionID != "" {
		t.Errorf("non-uuid accepted: %q", r.SessionID)
	}
}
