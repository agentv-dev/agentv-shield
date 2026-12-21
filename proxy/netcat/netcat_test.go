package netcat

import "testing"

func TestClassify(t *testing.T) {
	cases := map[string]string{
		"api.anthropic.com":             LLM,
		"API.OpenAI.com":                LLM,
		"pastebin.com":                  Paste,
		"webhook.site":                  Paste,
		"0x0.st":                        Paste,
		"registry.npmjs.org":            Known,
		"github.com":                    Known,
		"objects.githubusercontent.com": Known,
		"localhost":                     Local,
		"127.0.0.1":                     Local,
		"192.168.1.20":                  Local,
		"::1":                           Local,
		"203.0.113.7":                   RawIP,
		"files.unknown-host.example":    Unknown,
		"notgithub.com":                 Unknown, // suffix match must respect label boundaries
	}
	for host, want := range cases {
		if got := Classify(host); got != want {
			t.Errorf("Classify(%q) = %q, want %q", host, got, want)
		}
	}
}

func TestPathCategoryDiscordWebhook(t *testing.T) {
	if got := PathCategory("discord.com", "/api/webhooks/123/abc"); got != Paste {
		t.Fatalf("discord webhook: %q", got)
	}
	if got := PathCategory("discord.com", "/channels/1"); got == Paste {
		t.Fatal("ordinary discord path treated as paste")
	}
}
