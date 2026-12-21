package secrets

import (
	"strings"
	"testing"
)

// Test secrets are assembled at runtime so this file never contains a
// literal that secret scanners (including our own CI scan) would flag.
func fake(prefix string, n int) string {
	const alphabet = "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW1xY"
	var b strings.Builder
	b.WriteString(prefix)
	for i := 0; i < n; i++ {
		b.WriteByte(alphabet[(i*7+3)%len(alphabet)])
	}
	return b.String()
}

func TestRedactTruePositives(t *testing.T) {
	cases := []struct {
		name, input, detector string
	}{
		{"anthropic", "ANTHROPIC_API_KEY=" + fake("sk-ant-api03-", 90), "anthropic-api-key"},
		{"openai", `client = OpenAI(api_key="` + fake("sk-proj-", 48) + `")`, "openai-api-key"},
		{"github", "git clone https://" + fake("ghp_", 36) + "@github.com/x/y", "github-token"},
		{"aws id", "aws_access_key_id = " + "AKIA" + "IOSFODNN7EXAMPLE", "aws-access-key-id"},
		{"stripe", "STRIPE=" + fake("sk_"+"live_", 24), "stripe-key"},
		{"google", "key=" + fake("AIza", 35), "google-api-key"},
		{"slack", "token: " + fake("xoxb-", 30), "slack-token"},
		{"pg", "DATABASE_URL=postgres://app:" + fake("", 16) + "@db.internal:5432/app", "connection-string-password"},
		{"bearer", `curl -H "Authorization: Bearer ` + fake("", 40) + `" https://api.x.io`, "bearer-token"},
		{"generic", `DB_PASSWORD="` + fake("", 18) + `"`, "generic-secret"},
		{"pem", "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA " + "PRIVATE KEY-----", "private-key"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out, f := Redact(c.input)
			if len(f) == 0 {
				t.Fatalf("no finding in %q", c.input)
			}
			if f[0].Detector != c.detector {
				t.Fatalf("detector = %s, want %s", f[0].Detector, c.detector)
			}
			if !strings.Contains(out, "«redacted:"+c.detector+":") {
				t.Fatalf("not redacted: %q", out)
			}
			secret := c.input[f[0].Start:f[0].End]
			if strings.Contains(out, secret) {
				t.Fatalf("secret still present in %q", out)
			}
		})
	}
}

func TestRedactFalsePositives(t *testing.T) {
	benign := []string{
		"npm test",
		"git commit -m 'fix token refresh logic'",
		`const apiKey = process.env.OPENAI_API_KEY`,
		`password = os.environ["DB_PASSWORD"]`,
		`API_KEY=your_api_key_here`,
		`SECRET=changeme`,
		`token: ${{ secrets.GITHUB_TOKEN }}`,
		"sk-learn is a library", // short, low entropy
		"function getToken() { return cache.token }",
		"postgres://localhost:5432/dev",
		"the secret: of success is persistence",
		"passwordless login flow",
		"https://github.com/anthropics/claude-code",
		"sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
	}
	for _, s := range benign {
		if out, f := Redact(s); len(f) > 0 {
			t.Errorf("false positive %s in %q -> %q", f[0].Detector, s, out)
		}
	}
}

func TestFingerprintStable(t *testing.T) {
	k := fake("sk-ant-api03-", 90)
	_, a := Redact("x=" + k)
	_, b := Redact("other context " + k + " here")
	if len(a) == 0 || len(b) == 0 || a[0].Fingerprint != b[0].Fingerprint {
		t.Fatal("fingerprint should be stable across contexts")
	}
}

func BenchmarkRedact4KB(b *testing.B) {
	text := strings.Repeat("const x = compute(a, b); // ordinary source line here\n", 80)
	b.SetBytes(int64(len(text)))
	for i := 0; i < b.N; i++ {
		Redact(text)
	}
}
