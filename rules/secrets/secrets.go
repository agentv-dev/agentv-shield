// Package secrets detects and redacts credentials in text. Patterns are our
// own, written in the spirit of gitleaks/trufflehog: provider-specific
// formats first, then keyword+entropy heuristics for generic secrets.
// All regexes are RE2 (linear time), so no input can cause catastrophic
// backtracking.
package secrets

import (
	"crypto/sha256"
	"encoding/hex"
	"math"
	"regexp"
	"sort"
	"strings"
)

type detector struct {
	id string
	re *regexp.Regexp
	// group is the capture group holding the secret (0 = whole match).
	group int
	// minEntropy > 0 requires the secret to have at least this many bits/char.
	minEntropy float64
	// keywords: cheap prefilter; detector runs only if one is present
	// (case-insensitive). Empty = always run.
	keywords []string
}

var detectors = []detector{
	{id: "private-key", re: regexp.MustCompile(`-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----|\z)`), keywords: []string{"private key"}},
	{id: "aws-access-key-id", re: regexp.MustCompile(`\b((?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16})\b`), group: 1, keywords: []string{"akia", "asia", "abia", "acca"}},
	{id: "aws-secret-access-key", re: regexp.MustCompile(`(?i)aws.{0,25}?(?:secret|private).{0,25}?[=:"'\s]\s*["']?([A-Za-z0-9/+=]{40})\b`), group: 1, minEntropy: 3.5, keywords: []string{"aws"}},
	{id: "anthropic-api-key", re: regexp.MustCompile(`\b(sk-ant-[A-Za-z0-9_\-]{20,})`), group: 1, keywords: []string{"sk-ant-"}},
	{id: "openai-api-key", re: regexp.MustCompile(`\b(sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,})`), group: 1, minEntropy: 3.0, keywords: []string{"sk-"}},
	{id: "github-token", re: regexp.MustCompile(`\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b`), group: 1, keywords: []string{"gh", "github_pat_"}},
	{id: "gitlab-token", re: regexp.MustCompile(`\b(glpat-[A-Za-z0-9_\-]{20,})`), group: 1, keywords: []string{"glpat-"}},
	{id: "slack-token", re: regexp.MustCompile(`\b(xox[abposr]-[A-Za-z0-9-]{10,})`), group: 1, keywords: []string{"xox"}},
	{id: "slack-webhook", re: regexp.MustCompile(`(https://hooks\.slack\.com/services/[A-Za-z0-9_/]{20,})`), group: 1, keywords: []string{"hooks.slack.com"}},
	{id: "stripe-key", re: regexp.MustCompile(`\b((?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,})`), group: 1, keywords: []string{"_live_", "_test_"}},
	{id: "google-api-key", re: regexp.MustCompile(`\b(AIza[0-9A-Za-z_\-]{35})`), group: 1, keywords: []string{"aiza"}},
	{id: "npm-token", re: regexp.MustCompile(`\b(npm_[A-Za-z0-9]{36})\b`), group: 1, keywords: []string{"npm_"}},
	{id: "pypi-token", re: regexp.MustCompile(`\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,})`), group: 1, keywords: []string{"pypi-"}},
	{id: "huggingface-token", re: regexp.MustCompile(`\b(hf_[A-Za-z0-9]{34,})\b`), group: 1, keywords: []string{"hf_"}},
	{id: "jwt", re: regexp.MustCompile(`\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})`), group: 1, keywords: []string{"eyj"}},
	{id: "connection-string-password", re: regexp.MustCompile(`(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|sqlserver)://[^:\s/@]+:([^@\s/]{3,})@`), group: 1, keywords: []string{"://"}},
	{id: "bearer-token", re: regexp.MustCompile(`(?i)\bbearer\s+([A-Za-z0-9_\-.=+/]{20,})`), group: 1, minEntropy: 3.0, keywords: []string{"bearer"}},
	{id: "generic-secret", re: regexp.MustCompile(`(?i)\b[a-z0-9_.\-]*(?:api[_-]?key|secret|token|passw(?:or)?d|pwd|credentials?|auth[_-]?key|access[_-]?key)[a-z0-9_.\-]*["']?\s*(?:=|:|:=|=>)\s*["']?([^\s"'&;,<>{}()\[\]]{8,200})`), group: 1, minEntropy: 3.3, keywords: []string{"key", "secret", "token", "pass", "pwd", "credential"}},
}

// placeholder values that look like secrets but are not.
var placeholderHints = []string{"xxxx", "****", "<", "${", "$(", "{{", "your_", "your-", "example", "changeme", "placeholder", "dummy", "redacted", "«", "process.env", "os.environ", "getenv"}

// Finding describes one redacted secret.
type Finding struct {
	Detector    string
	Fingerprint string // first 8 hex chars of sha256(secret)
	Start, End  int    // byte offsets of the secret in the input
}

type span struct {
	start, end int
	det        string
	fp         string
}

// Redact returns text with every detected secret replaced by
// «redacted:<detector>:<fingerprint>», plus the findings.
func Redact(text string) (string, []Finding) {
	if len(text) < 8 {
		return text, nil
	}
	lower := strings.ToLower(text)
	var spans []span
	for _, d := range detectors {
		if len(d.keywords) > 0 && !containsAny(lower, d.keywords) {
			continue
		}
		for _, m := range d.re.FindAllStringSubmatchIndex(text, -1) {
			s, e := m[2*d.group], m[2*d.group+1]
			if s < 0 {
				continue
			}
			secret := text[s:e]
			if d.minEntropy > 0 {
				if isPlaceholder(secret) || Entropy(secret) < d.minEntropy {
					continue
				}
			}
			spans = append(spans, span{s, e, d.id, Fingerprint(secret)})
		}
	}
	if len(spans) == 0 {
		return text, nil
	}
	// Earlier detectors are more specific; keep the first span claiming a range.
	sort.SliceStable(spans, func(i, j int) bool { return spans[i].start < spans[j].start })
	var b strings.Builder
	var findings []Finding
	last := 0
	for _, sp := range spans {
		if sp.start < last {
			continue // overlaps an already-redacted region
		}
		b.WriteString(text[last:sp.start])
		b.WriteString("«redacted:" + sp.det + ":" + sp.fp + "»")
		findings = append(findings, Finding{Detector: sp.det, Fingerprint: sp.fp, Start: sp.start, End: sp.end})
		last = sp.end
	}
	b.WriteString(text[last:])
	return b.String(), findings
}

// Fingerprint is a short, non-reversible identifier for a secret.
func Fingerprint(secret string) string {
	h := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(h[:4])
}

// Entropy returns Shannon entropy in bits per character.
func Entropy(s string) float64 {
	if s == "" {
		return 0
	}
	var freq [256]int
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}
	n := float64(len(s))
	var h float64
	for _, c := range freq {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

func isPlaceholder(s string) bool {
	l := strings.ToLower(s)
	for _, p := range placeholderHints {
		if strings.Contains(l, p) {
			return true
		}
	}
	return false
}

func containsAny(s string, subs []string) bool {
	for _, x := range subs {
		if strings.Contains(s, x) {
			return true
		}
	}
	return false
}
