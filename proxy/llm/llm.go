// Package llm recognises LLM API traffic, parses requests and (streaming)
// responses for model, token usage and tool calls, and prices the usage.
//
// Wire formats verified 2026-12-20 against the providers' docs:
//   - Anthropic Messages: SSE message_start (message.usage), content_block_start
//     (tool_use name), message_delta (cumulative usage), message_stop.
//   - OpenAI Chat Completions: chat.completion.chunk; usage only on the last
//     chunk when stream_options.include_usage=true; data: [DONE].
//   - OpenAI Responses: typed events; usage on the Response object carried by
//     response.completed / response.incomplete (fields from the Response
//     schema; the streaming envelope is parsed tolerantly).
//   - Ollama: NDJSON, final object has done=true, prompt_eval_count, eval_count.
//   - Gemini: usageMetadata (promptTokenCount, candidatesTokenCount,
//     cachedContentTokenCount) — parsed, not priced.
package llm

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
)

// API identifies a wire format.
type API string

const (
	APINone            API = ""
	APIAnthropic       API = "anthropic.messages"
	APIAnthropicCount  API = "anthropic.count_tokens"
	APIOpenAIChat      API = "openai.chat"
	APIOpenAIResponses API = "openai.responses"
	APIOpenAIOther     API = "openai.other"
	APIGemini          API = "gemini.generate"
	APIOllama          API = "ollama"
)

// Endpoint is a recognised LLM endpoint.
type Endpoint struct {
	Provider string // anthropic, openai, azure-openai, github-copilot, openrouter, mistral, groq, xai, deepseek, gemini, ollama
	API      API
	Model    string // from the path, when the path carries it (Gemini, Azure deployment)
}

// IsLLMHost reports whether host is a known LLM provider host (any path).
func IsLLMHost(host string) (provider string, ok bool) {
	h := strings.ToLower(host)
	switch {
	case h == "api.anthropic.com":
		return "anthropic", true
	case h == "api.openai.com":
		return "openai", true
	case strings.HasSuffix(h, ".openai.azure.com"):
		return "azure-openai", true
	case h == "githubcopilot.com" || strings.HasSuffix(h, ".githubcopilot.com"):
		return "github-copilot", true
	case h == "openrouter.ai":
		return "openrouter", true
	case h == "api.mistral.ai":
		return "mistral", true
	case h == "api.groq.com":
		return "groq", true
	case h == "api.x.ai":
		return "xai", true
	case h == "api.deepseek.com":
		return "deepseek", true
	case h == "generativelanguage.googleapis.com":
		return "gemini", true
	case h == "api2.cursor.sh" || h == "api3.cursor.sh" || strings.HasSuffix(h, ".cursor.sh"):
		return "cursor", true
	}
	return "", false
}

var geminiModelRe = regexp.MustCompile(`/models/([^/:]+):(stream)?[gG]enerateContent`)
var azureDeployRe = regexp.MustCompile(`/openai/deployments/([^/]+)/`)

// Detect classifies a request. localOllama marks a plain-HTTP request to a
// loopback port that looks like Ollama / LM Studio.
func Detect(host, path string) (Endpoint, bool) {
	provider, ok := IsLLMHost(host)
	p := strings.ToLower(path)
	if i := strings.IndexByte(p, '?'); i >= 0 {
		p = p[:i]
	}
	if !ok {
		if isLoopback(host) && (strings.HasSuffix(p, "/api/chat") || strings.HasSuffix(p, "/api/generate")) {
			return Endpoint{Provider: "ollama", API: APIOllama}, true
		}
		if isLoopback(host) && strings.HasSuffix(p, "/v1/chat/completions") {
			return Endpoint{Provider: "local", API: APIOpenAIChat}, true
		}
		return Endpoint{}, false
	}
	ep := Endpoint{Provider: provider}
	switch {
	case provider == "anthropic" && strings.HasSuffix(p, "/v1/messages/count_tokens"):
		ep.API = APIAnthropicCount
	case provider == "anthropic" && strings.HasSuffix(p, "/v1/messages"):
		ep.API = APIAnthropic
	case provider == "gemini":
		if m := geminiModelRe.FindStringSubmatch(path); m != nil {
			ep.API, ep.Model = APIGemini, m[1]
		}
	case strings.HasSuffix(p, "/chat/completions"):
		ep.API = APIOpenAIChat
	case strings.HasSuffix(p, "/responses"):
		ep.API = APIOpenAIResponses
	case provider != "anthropic" && provider != "cursor":
		ep.API = APIOpenAIOther
	}
	if provider == "azure-openai" {
		if m := azureDeployRe.FindStringSubmatch(path); m != nil {
			ep.Model = m[1]
		}
	}
	return ep, true
}

func isLoopback(host string) bool {
	h := strings.ToLower(host)
	if i := strings.LastIndexByte(h, ':'); i >= 0 && !strings.HasSuffix(h, "]") {
		h = h[:i]
	}
	return h == "localhost" || h == "127.0.0.1" || h == "[::1]" || h == "::1"
}

// Request is what we learn from a request body. No content is kept.
type Request struct {
	Model        string   `json:"model,omitempty"`
	Stream       bool     `json:"stream"`
	IncludeUsage bool     `json:"include_usage,omitempty"`
	Messages     int      `json:"messages"`
	Tools        []string `json:"tools,omitempty"`
	SystemBytes  int      `json:"system_bytes,omitempty"`
	MaxTokens    int64    `json:"max_tokens,omitempty"`
	Speed        string   `json:"speed,omitempty"`
	Thinking     string   `json:"thinking,omitempty"`
	// SessionID is extracted from Anthropic metadata.user_id when it carries
	// a Claude Code session ("…session_<uuid>"); only the uuid is kept.
	SessionID string `json:"-"`
}

// sessionRe finds the agent's session id in metadata.user_id: Claude Code
// sends either "user_<h>_account_<id>_session_<uuid>" or, in newer
// versions, a JSON string {"device_id":...,"session_id":"<uuid>"}.
var sessionRe = regexp.MustCompile(`session(?:_id"?\s*[:=]\s*"?|_)([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})`)

// ParseRequest extracts metadata from a JSON request body.
func ParseRequest(ep Endpoint, body []byte) Request {
	var r Request
	var m map[string]any
	if len(body) == 0 || json.Unmarshal(body, &m) != nil {
		return r
	}
	r.Model, _ = m["model"].(string)
	if r.Model == "" {
		r.Model = ep.Model
	}
	r.Stream, _ = m["stream"].(bool)
	if ep.API == APIGemini || strings.Contains(string(ep.API), "stream") {
		r.Stream = true
	}
	if so, ok := m["stream_options"].(map[string]any); ok {
		r.IncludeUsage, _ = so["include_usage"].(bool)
	}
	switch v := m["messages"].(type) {
	case []any:
		r.Messages = len(v)
	}
	if r.Messages == 0 {
		if v, ok := m["input"].([]any); ok {
			r.Messages = len(v)
		} else if _, ok := m["input"].(string); ok {
			r.Messages = 1
		} else if v, ok := m["contents"].([]any); ok {
			r.Messages = len(v)
		}
	}
	if tools, ok := m["tools"].([]any); ok {
		for _, t := range tools {
			tm, _ := t.(map[string]any)
			name, _ := tm["name"].(string)
			if name == "" {
				if fn, ok := tm["function"].(map[string]any); ok {
					name, _ = fn["name"].(string)
				}
			}
			if name == "" {
				name, _ = tm["type"].(string)
			}
			if name != "" && len(r.Tools) < 256 {
				r.Tools = append(r.Tools, name)
			}
		}
	}
	switch s := m["system"].(type) {
	case string:
		r.SystemBytes = len(s)
	case []any:
		b, _ := json.Marshal(s)
		r.SystemBytes = len(b)
	}
	for _, k := range []string{"max_tokens", "max_completion_tokens", "max_output_tokens"} {
		if f, ok := m[k].(float64); ok {
			r.MaxTokens = int64(f)
		}
	}
	r.Speed, _ = m["speed"].(string)
	if th, ok := m["thinking"].(map[string]any); ok {
		r.Thinking, _ = th["type"].(string)
	}
	if md, ok := m["metadata"].(map[string]any); ok {
		if uid, ok := md["user_id"].(string); ok {
			if s := sessionRe.FindStringSubmatch(uid); s != nil {
				r.SessionID = strings.ToLower(s[1])
			}
		}
	}
	return r
}

// Usage is normalised token usage.
type Usage struct {
	// Input is uncached input (Anthropic semantics). For OpenAI it is
	// prompt_tokens minus cached tokens.
	Input        int64  `json:"input"`
	Output       int64  `json:"output"`
	CacheRead    int64  `json:"cache_read,omitempty"`
	CacheWrite   int64  `json:"cache_write,omitempty"` // total; 5m+1h when the breakdown is known
	CacheWrite5m int64  `json:"cache_write_5m,omitempty"`
	CacheWrite1h int64  `json:"cache_write_1h,omitempty"`
	Reasoning    int64  `json:"reasoning,omitempty"`
	Speed        string `json:"speed,omitempty"`
	Geo          string `json:"inference_geo,omitempty"`
}

// PromptTokens is all input tokens, cached or not.
func (u Usage) PromptTokens() int64 { return u.Input + u.CacheRead + u.CacheWrite }

// Result is what we learn from a response.
type Result struct {
	Model      string   `json:"model,omitempty"`
	ID         string   `json:"id,omitempty"`
	StopReason string   `json:"stop_reason,omitempty"`
	Usage      Usage    `json:"usage"`
	HaveUsage  bool     `json:"have_usage"`
	ToolCalls  []string `json:"tool_calls,omitempty"`
	Events     int      `json:"events,omitempty"`
	Errors     int      `json:"parse_errors,omitempty"`
	Error      string   `json:"error,omitempty"` // API error type, when the body is an error
}

const (
	maxJSONBody  = 8 << 20
	maxSSEEvent  = 1 << 20
	maxToolCalls = 128
)

// Parser consumes a response body incrementally. It never blocks the
// caller's forwarding: Feed is called after bytes are written downstream.
type Parser struct {
	ep   Endpoint
	mode int // 0 json, 1 sse, 2 ndjson
	buf  bytes.Buffer
	line bytes.Buffer
	data bytes.Buffer
	name string
	skip bool
	res  Result
}

// NewParser picks the framing from the endpoint and content type.
func NewParser(ep Endpoint, contentType string) *Parser {
	p := &Parser{ep: ep}
	ct := strings.ToLower(contentType)
	switch {
	case strings.Contains(ct, "text/event-stream"):
		p.mode = 1
	case strings.Contains(ct, "ndjson") || ep.API == APIOllama:
		p.mode = 2
	}
	return p
}

// Feed consumes the next chunk.
func (p *Parser) Feed(b []byte) {
	if p.mode == 0 {
		if p.buf.Len()+len(b) <= maxJSONBody {
			p.buf.Write(b)
		} else {
			p.skip = true
		}
		return
	}
	for len(b) > 0 {
		i := bytes.IndexByte(b, '\n')
		if i < 0 {
			if p.line.Len()+len(b) <= maxSSEEvent {
				p.line.Write(b)
			} else {
				p.skip = true
			}
			return
		}
		if !p.skip && p.line.Len()+i <= maxSSEEvent {
			p.line.Write(b[:i])
			p.onLine(bytes.TrimSuffix(p.line.Bytes(), []byte{'\r'}))
		}
		p.skip = false
		p.line.Reset()
		b = b[i+1:]
	}
}

func (p *Parser) onLine(l []byte) {
	if p.mode == 2 {
		if len(bytes.TrimSpace(l)) > 0 {
			p.dispatch("", l)
		}
		return
	}
	switch {
	case len(l) == 0:
		if p.data.Len() > 0 {
			p.dispatch(p.name, p.data.Bytes())
		}
		p.data.Reset()
		p.name = ""
	case bytes.HasPrefix(l, []byte("data:")):
		d := bytes.TrimPrefix(bytes.TrimPrefix(l, []byte("data:")), []byte(" "))
		if p.data.Len() > 0 {
			p.data.WriteByte('\n')
		}
		if p.data.Len()+len(d) <= maxSSEEvent {
			p.data.Write(d)
		}
	case bytes.HasPrefix(l, []byte("event:")):
		p.name = string(bytes.TrimSpace(bytes.TrimPrefix(l, []byte("event:"))))
	}
}

// Close finishes parsing and returns the result.
func (p *Parser) Close() Result {
	switch p.mode {
	case 0:
		if !p.skip && p.buf.Len() > 0 {
			p.dispatch("", p.buf.Bytes())
		}
	default:
		if p.line.Len() > 0 {
			p.onLine(p.line.Bytes())
		}
		if p.data.Len() > 0 {
			p.dispatch(p.name, p.data.Bytes())
		}
	}
	return p.res
}

// fast-path filters: most streaming events carry only text deltas.
var (
	reUsageObj = regexp.MustCompile(`"usage"\s*:\s*\{`)
)

func (p *Parser) dispatch(name string, data []byte) {
	p.res.Events++
	if bytes.Equal(data, []byte("[DONE]")) {
		return
	}
	switch p.ep.API {
	case APIAnthropic, APIAnthropicCount:
		if name == "content_block_delta" || name == "ping" {
			return
		}
	case APIOpenAIChat, APIOpenAIOther:
		if p.res.Model != "" && !bytes.Contains(data, []byte("tool_calls")) && !reUsageObj.Match(data) &&
			!bytes.Contains(data, []byte("finish_reason\":\"")) && !bytes.Contains(data, []byte(`"error"`)) {
			return
		}
	case APIOpenAIResponses:
		if name != "" && strings.HasSuffix(name, ".delta") {
			return
		}
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		p.res.Errors++
		return
	}
	switch p.ep.API {
	case APIAnthropic, APIAnthropicCount:
		p.anthropic(m)
	case APIOpenAIChat, APIOpenAIOther:
		p.openaiChat(m)
	case APIOpenAIResponses:
		p.openaiResponses(m)
	case APIOllama:
		p.ollama(m)
	case APIGemini:
		p.gemini(m)
	}
}

func i64(v any) int64 {
	if f, ok := v.(float64); ok {
		return int64(f)
	}
	return 0
}

func str(v any) string { s, _ := v.(string); return s }

func obj(v any) map[string]any { m, _ := v.(map[string]any); return m }

func (p *Parser) tool(name string) {
	if name != "" && len(p.res.ToolCalls) < maxToolCalls {
		p.res.ToolCalls = append(p.res.ToolCalls, name)
	}
}

func (p *Parser) errorObj(m map[string]any) bool {
	if e := obj(m["error"]); e != nil {
		p.res.Error = str(e["type"])
		if p.res.Error == "" {
			p.res.Error = str(e["code"])
		}
		if p.res.Error == "" {
			p.res.Error = "error"
		}
		return true
	}
	return false
}

// anthropicUsage merges a usage object; message_delta counts are cumulative,
// so later values replace earlier ones when present.
func (p *Parser) anthropicUsage(u map[string]any) {
	if u == nil {
		return
	}
	p.res.HaveUsage = true
	set := func(dst *int64, k string) {
		if v, ok := u[k]; ok && v != nil {
			*dst = i64(v)
		}
	}
	set(&p.res.Usage.Input, "input_tokens")
	set(&p.res.Usage.Output, "output_tokens")
	set(&p.res.Usage.CacheRead, "cache_read_input_tokens")
	set(&p.res.Usage.CacheWrite, "cache_creation_input_tokens")
	if cc := obj(u["cache_creation"]); cc != nil {
		p.res.Usage.CacheWrite5m = i64(cc["ephemeral_5m_input_tokens"])
		p.res.Usage.CacheWrite1h = i64(cc["ephemeral_1h_input_tokens"])
	}
	if s := str(u["speed"]); s != "" {
		p.res.Usage.Speed = s
	}
	if g := str(u["inference_geo"]); g != "" {
		p.res.Usage.Geo = g
	}
}

func (p *Parser) anthropic(m map[string]any) {
	switch str(m["type"]) {
	case "message_start":
		msg := obj(m["message"])
		p.res.Model, p.res.ID = str(msg["model"]), str(msg["id"])
		p.anthropicUsage(obj(msg["usage"]))
	case "content_block_start":
		cb := obj(m["content_block"])
		if t := str(cb["type"]); t == "tool_use" || t == "server_tool_use" || t == "mcp_tool_use" {
			p.tool(str(cb["name"]))
		}
	case "message_delta":
		if d := obj(m["delta"]); d != nil {
			if s := str(d["stop_reason"]); s != "" {
				p.res.StopReason = s
			}
		}
		p.anthropicUsage(obj(m["usage"]))
	case "error":
		p.errorObj(m)
	case "message": // non-streaming response
		p.res.Model, p.res.ID, p.res.StopReason = str(m["model"]), str(m["id"]), str(m["stop_reason"])
		p.anthropicUsage(obj(m["usage"]))
		if c, ok := m["content"].([]any); ok {
			for _, b := range c {
				bm := obj(b)
				if t := str(bm["type"]); t == "tool_use" || t == "server_tool_use" || t == "mcp_tool_use" {
					p.tool(str(bm["name"]))
				}
			}
		}
	default:
		if p.ep.API == APIAnthropicCount {
			if v, ok := m["input_tokens"]; ok {
				p.res.Usage.Input = i64(v) // informational; count_tokens is not billed
			}
		}
		p.errorObj(m)
	}
}

func (p *Parser) openaiUsage(u map[string]any) {
	if u == nil {
		return
	}
	p.res.HaveUsage = true
	prompt := i64(u["prompt_tokens"])
	out := i64(u["completion_tokens"])
	if _, ok := u["input_tokens"]; ok { // Responses API naming
		prompt = i64(u["input_tokens"])
		out = i64(u["output_tokens"])
	}
	var cached, reasoning int64
	for _, k := range []string{"prompt_tokens_details", "input_tokens_details"} {
		if d := obj(u[k]); d != nil {
			cached = i64(d["cached_tokens"])
		}
	}
	for _, k := range []string{"completion_tokens_details", "output_tokens_details"} {
		if d := obj(u[k]); d != nil {
			reasoning = i64(d["reasoning_tokens"])
		}
	}
	if cached > prompt {
		cached = prompt
	}
	p.res.Usage.Input = prompt - cached
	p.res.Usage.CacheRead = cached
	p.res.Usage.Output = out
	p.res.Usage.Reasoning = reasoning
}

func (p *Parser) openaiChat(m map[string]any) {
	if p.errorObj(m) {
		return
	}
	if s := str(m["model"]); s != "" {
		p.res.Model = s
	}
	if s := str(m["id"]); s != "" && p.res.ID == "" {
		p.res.ID = s
	}
	if ch, ok := m["choices"].([]any); ok {
		for _, c := range ch {
			cm := obj(c)
			if fr := str(cm["finish_reason"]); fr != "" {
				p.res.StopReason = fr
			}
			for _, k := range []string{"delta", "message"} {
				d := obj(cm[k])
				if tcs, ok := d["tool_calls"].([]any); ok {
					for _, tc := range tcs {
						p.tool(str(obj(obj(tc)["function"])["name"]))
					}
				}
			}
		}
	}
	p.openaiUsage(obj(m["usage"]))
}

func (p *Parser) openaiResponses(m map[string]any) {
	if p.errorObj(m) {
		return
	}
	t := str(m["type"])
	switch {
	case t == "response.output_item.added" || t == "response.output_item.done":
		it := obj(m["item"])
		if t == "response.output_item.added" && str(it["type"]) == "function_call" {
			p.tool(str(it["name"]))
		}
		return
	case strings.HasPrefix(t, "response."):
		if r := obj(m["response"]); r != nil {
			p.responseObj(r, false)
		}
		return
	case t == "error":
		p.res.Error = str(m["code"])
		return
	}
	if str(m["object"]) == "response" { // non-streaming
		p.responseObj(m, true)
	}
}

func (p *Parser) responseObj(r map[string]any, tools bool) {
	if s := str(r["model"]); s != "" {
		p.res.Model = s
	}
	if s := str(r["id"]); s != "" {
		p.res.ID = s
	}
	if s := str(r["status"]); s != "" {
		p.res.StopReason = s
	}
	if u := obj(r["usage"]); u != nil {
		p.openaiUsage(u)
	}
	if tools {
		if out, ok := r["output"].([]any); ok {
			for _, it := range out {
				if im := obj(it); str(im["type"]) == "function_call" {
					p.tool(str(im["name"]))
				}
			}
		}
	}
}

func (p *Parser) ollama(m map[string]any) {
	if s := str(m["model"]); s != "" {
		p.res.Model = s
	}
	if done, _ := m["done"].(bool); done {
		p.res.HaveUsage = true
		p.res.Usage.Input = i64(m["prompt_eval_count"])
		p.res.Usage.Output = i64(m["eval_count"])
		p.res.StopReason = str(m["done_reason"])
	}
	if msg := obj(m["message"]); msg != nil {
		if tcs, ok := msg["tool_calls"].([]any); ok {
			for _, tc := range tcs {
				p.tool(str(obj(obj(tc)["function"])["name"]))
			}
		}
	}
}

func (p *Parser) gemini(m map[string]any) {
	if p.errorObj(m) {
		return
	}
	if s := str(m["modelVersion"]); s != "" {
		p.res.Model = s
	}
	if u := obj(m["usageMetadata"]); u != nil {
		p.res.HaveUsage = true
		prompt := i64(u["promptTokenCount"])
		cached := i64(u["cachedContentTokenCount"])
		if cached > prompt {
			cached = prompt
		}
		p.res.Usage.Input = prompt - cached
		p.res.Usage.CacheRead = cached
		p.res.Usage.Output = i64(u["candidatesTokenCount"]) + i64(u["thoughtsTokenCount"])
		p.res.Usage.Reasoning = i64(u["thoughtsTokenCount"])
	}
	if cands, ok := m["candidates"].([]any); ok {
		for _, c := range cands {
			cm := obj(c)
			if fr := str(cm["finishReason"]); fr != "" {
				p.res.StopReason = fr
			}
			if parts, ok := obj(cm["content"])["parts"].([]any); ok {
				for _, pt := range parts {
					if fc := obj(obj(pt)["functionCall"]); fc != nil {
						p.tool(str(fc["name"]))
					}
				}
			}
		}
	}
}
