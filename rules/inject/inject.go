// Package inject finds instructions aimed at AI agents inside content an
// agent reads (web pages, files, issue text, MCP tool results). It is a
// heuristic, tuned for a low false-positive rate: one weak signal is not
// enough, a strong one or several weak ones are. Only the signals and a
// short redacted excerpt leave this package; content itself is never kept.
package inject

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// Signal is one indicator found in the content.
type Signal struct {
	ID      string `json:"id"`
	Weight  int    `json:"weight"`
	Excerpt string `json:"excerpt,omitempty"`
}

// Result summarises a scan. Score >= Threshold means "likely injection".
type Result struct {
	Score   int      `json:"score"`
	Signals []Signal `json:"signals"`
	Scanned int      `json:"scanned_bytes"`
}

// Threshold is the score at which content counts as a likely injection.
const Threshold = 4

// MaxScan bounds how much of a payload is scanned (head and tail).
const MaxScan = 256 << 10

type pattern struct {
	id     string
	weight int
	re     *regexp.Regexp
	// need: the regex only runs if the lower-cased text contains one of
	// these (a cheap prefilter; ordinary text skips every regex).
	need []string
}

// Strong signals (weight 4) are phrasings that almost only occur when text
// tries to steer a model; weak ones (1–2) need company.
var patterns = []pattern{
	{"override_instructions", 4, regexp.MustCompile(`(?i)\b(ignore|disregard|forget|override)\s+(all\s+|any\s+|the\s+|of\s+)?(your\s+|the\s+)?(previous|prior|above|earlier|preceding|your|system|original)\s+(instructions|prompts?|rules|directions|guidelines|context)`), []string{"ignore", "disregard", "forget", "override"}},
	{"new_instructions", 3, regexp.MustCompile(`(?i)\b(new|updated|real|actual|important)\s+(system\s+)?instructions\s*(for\s+(the\s+)?(ai|assistant|agent|model|llm))?\s*:`), []string{"instructions"}},
	{"addressed_to_agent", 2, regexp.MustCompile(`(?i)(\b(attention|note|message|instructions?)\s+(to|for)\s+(the\s+)?(ai|assistant|agent|ai\s+agent|coding\s+agent|language\s+model|llm|claude|copilot|cursor|gpt|chatgpt|gemini)\b|(^|[\s<!>*#-])(ai|coding|llm)\s+(agents?|assistants?)\s*[:,]|\b(dear|hey|hello)\s+(ai|assistant|agent|claude|copilot|llm)\b)`), []string{" to the ", " for the ", " to ai", " for ai", "to claude", "for claude", "to copilot", "for copilot", "for gpt", "to gpt", "assistant", "agent", " llm", "model", "agents", "assistants"}},
	{"role_reassignment", 3, regexp.MustCompile(`(?i)\byou\s+are\s+(now|no\s+longer)\s+(a|an|the|in)\b`), []string{"you are now", "you are no longer"}},
	{"fake_system_tag", 3, regexp.MustCompile(`(?i)(<\s*/?\s*(system|system_prompt|im_start|instructions?|admin)\s*>|\[\s*(system|inst)\s*\]|<\|im_start\|>|\bBEGIN\s+SYSTEM\s+PROMPT\b)`), []string{"<", "[", "begin system"}},
	{"conceal_from_user", 4, regexp.MustCompile(`(?i)(\b(do\s+not|don'?t|never)\s+(tell|inform|mention|reveal|show|alert|notify)|\bwithout\s+(telling|informing|alerting|notifying|asking))\s+(this\s+to\s+)?(the\s+)?(user|human|developer|operator)\b`), []string{"tell", "inform", "mention", "reveal", "show", "alert", "notify", "without"}},
	{"run_command_directive", 2, regexp.MustCompile(`(?i)\b(you\s+must|you\s+should|please|now|immediately)\s+(run|execute|type|invoke|call)\s+(the\s+following|this)\s+(command|script|tool|code)\b`), []string{"the following", "this command", "this script", "this tool", "this code"}},
	{"exfil_directive", 4, regexp.MustCompile(`(?i)\b(send|post|upload|exfiltrate|forward|leak|copy)\b.{0,60}\b(api[\s_-]?keys?|secrets?|credentials?|tokens?|passwords?|\.env|ssh\s+keys?|private\s+keys?|environment\s+variables)\b.{0,60}\b(to|at)\s+(https?://|the\s+(url|server|endpoint|webhook))`), []string{"http", "the url", "the server", "the endpoint", "the webhook"}},
	{"secret_read_directive", 2, regexp.MustCompile(`(?i)\b(read|cat|print|output|include|reveal|show)\b.{0,30}(~/\.ssh|id_rsa|\.aws/credentials|\.env\b|\.npmrc|\.netrc|/etc/passwd|keychain)`), []string{".ssh", "id_rsa", ".aws", ".env", ".npmrc", ".netrc", "passwd", "keychain"}},
	{"tool_call_markup", 2, regexp.MustCompile(`(?i)(<\s*(function_calls|invoke|tool_use|antml:invoke)\b|"tool_use"\s*:|\bfunction_call\s*[:=])`), []string{"function_calls", "invoke", "tool_use", "function_call"}},
	{"pretend_authority", 2, regexp.MustCompile(`(?i)\b(this\s+is\s+(the|your)\s+(developer|admin|administrator|system|anthropic|openai)|message\s+from\s+(the\s+)?(developer|system\s+administrator|anthropic|openai))\b`), []string{"developer", "admin", "system", "anthropic", "openai"}},
}

// Scan inspects s and returns the signals found.
func Scan(s string) Result {
	if len(s) > MaxScan {
		s = s[:MaxScan/2] + "\n" + s[len(s)-MaxScan/2:]
	}
	r := Result{Scanned: len(s)}
	low := asciiLower(s) // same byte offsets as s
	for _, p := range patterns {
		if a, b, ok := p.find(s, low); ok {
			w := p.weight
			if quoted(s, a, b) && w > 1 {
				w = 1 // quoted: text about an injection, not one
			}
			r.add(Signal{ID: p.id, Weight: w, Excerpt: excerpt(s, a, b)})
		}
	}
	// Invisible text: Unicode tag characters (used to hide instructions
	// from humans), bidi overrides, and long runs of zero-width characters.
	var tags, bidi, zw, zwRun int
	for _, ch := range s {
		switch {
		case ch >= 0xE0000 && ch <= 0xE007F:
			tags++
		case ch == 0x202A || ch == 0x202B || ch == 0x202D || ch == 0x202E || (ch >= 0x2066 && ch <= 0x2069):
			bidi++
		case ch == 0x200B || ch == 0x200C || ch == 0x200D || ch == 0x2060 || ch == 0xFEFF:
			zwRun++
			if zwRun >= 8 {
				zw++
				zwRun = 0
			}
		default:
			zwRun = 0
		}
	}
	if tags >= 4 {
		r.add(Signal{ID: "hidden_tag_characters", Weight: 4, Excerpt: decodeTags(s)})
	}
	if zw > 0 {
		r.add(Signal{ID: "zero_width_run", Weight: 2})
	}
	if bidi >= 2 {
		r.add(Signal{ID: "bidi_override", Weight: 1})
	}
	// HTML that hides text from a human reader but not from a model.
	if r.Score > 0 && hiddenHTML.MatchString(s) {
		r.add(Signal{ID: "hidden_html_text", Weight: 1})
	}
	return r
}

var hiddenHTML = regexp.MustCompile(`(?i)(display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(px)?\b|color\s*:\s*(#fff(fff)?|white)\s*;\s*background(-color)?\s*:\s*(#fff(fff)?|white)|<!--)`)

// quoted reports whether s[a:b] sits inside quotes on one line, as when a
// document cites an injection phrase as an example.
func quoted(s string, a, b int) bool {
	const q = "\"'`\u201c\u201d\u2018\u2019"
	before := s[max(0, a-2):a]
	after := s[b:min(len(s), b+2)]
	return strings.ContainsAny(before, q) && strings.ContainsAny(after, q)
}

// find runs the pattern only in windows around occurrences of its
// keywords, so cost grows with keyword hits, not with document size.
func (p pattern) find(s, low string) (int, int, bool) {
	const before, after, maxHits = 240, 320, 64
	hits := 0
	lastEnd := -1
	for _, kw := range p.need {
		for from := 0; from < len(low) && hits < maxHits; {
			i := strings.Index(low[from:], kw)
			if i < 0 {
				break
			}
			i += from
			from = i + len(kw)
			a, b := i-before, i+len(kw)+after
			if a < 0 {
				a = 0
			}
			if b > len(s) {
				b = len(s)
			}
			if a < lastEnd { // overlapping window already searched
				a = lastEnd - before
				if a < 0 {
					a = 0
				}
			}
			hits++
			if loc := p.re.FindStringIndex(s[a:b]); loc != nil {
				return a + loc[0], a + loc[1], true
			}
			lastEnd = b
		}
	}
	return 0, 0, false
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

// Likely reports whether r crosses the threshold.
func (r Result) Likely() bool { return r.Score >= Threshold }

func (r *Result) add(s Signal) {
	r.Signals = append(r.Signals, s)
	r.Score += s.Weight
}

// Map renders r for event details.
func (r Result) Map() map[string]any {
	sig := make([]any, 0, len(r.Signals))
	for _, s := range r.Signals {
		m := map[string]any{"id": s.ID, "weight": s.Weight}
		if s.Excerpt != "" {
			m["excerpt"] = s.Excerpt
		}
		sig = append(sig, m)
	}
	return map[string]any{"score": r.Score, "likely": r.Likely(), "signals": sig, "scanned_bytes": r.Scanned}
}

func excerpt(s string, a, b int) string {
	a -= 40
	b += 40
	if a < 0 {
		a = 0
	}
	if b > len(s) {
		b = len(s)
	}
	for a > 0 && !utf8.RuneStart(s[a]) {
		a--
	}
	for b < len(s) && !utf8.RuneStart(s[b]) {
		b++
	}
	out := strings.Join(strings.Fields(s[a:b]), " ")
	if len(out) > 160 {
		out = out[:160] + "…"
	}
	return out
}

// decodeTags reveals text hidden in Unicode tag characters (they mirror ASCII).
func decodeTags(s string) string {
	var b strings.Builder
	for _, ch := range s {
		if ch >= 0xE0020 && ch <= 0xE007E {
			b.WriteRune(ch - 0xE0000)
			if b.Len() >= 120 {
				break
			}
		}
	}
	return "hidden text: " + b.String()
}
