package claudecode

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInstallPreservesAndIsIdempotent(t *testing.T) {
	p := filepath.Join(t.TempDir(), ".claude", "settings.json")
	os.MkdirAll(filepath.Dir(p), 0o700)
	orig := `{"model":"x","hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"my-own-hook"}]}]}}`
	os.WriteFile(p, []byte(orig), 0o600)

	for i := 0; i < 2; i++ { // twice: must not duplicate
		if err := Install(p, "http://127.0.0.1:47821", "tok", 3, "/opt/agentv"); err != nil {
			t.Fatal(err)
		}
	}
	st, err := Check(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.InstalledFor) != len(HookEvents) {
		t.Fatalf("installed for %v", st.InstalledFor)
	}
	if st.URL != "http://127.0.0.1:47821"+HookPath {
		t.Fatalf("url %q", st.URL)
	}
	var s map[string]any
	b, _ := os.ReadFile(p)
	json.Unmarshal(b, &s)
	if s["model"] != "x" {
		t.Fatal("other settings lost")
	}
	pre := s["hooks"].(map[string]any)["PreToolUse"].([]any)
	if len(pre) != 2 {
		t.Fatalf("expected user's hook + ours, got %d", len(pre))
	}
	ss := s["hooks"].(map[string]any)["SessionStart"].([]any)[0].(map[string]any)["hooks"].([]any)[0].(map[string]any)
	if ss["type"] != "command" || ss["command"] != "/opt/agentv" {
		t.Fatalf("SessionStart must be a command hook: %v", ss)
	}
	if _, err := os.Stat(p + ".agentv-bak"); err != nil {
		t.Fatal("backup not written")
	}

	if err := Uninstall(p); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(p)
	json.Unmarshal(b, &s)
	hooks := s["hooks"].(map[string]any)
	if len(hooks) != 1 || len(hooks["PreToolUse"].([]any)) != 1 {
		t.Fatalf("uninstall should leave only the user's hook: %s", b)
	}
}

func TestInstallRefusesInvalidJSON(t *testing.T) {
	p := filepath.Join(t.TempDir(), "settings.json")
	os.WriteFile(p, []byte("{not json"), 0o600)
	if err := Install(p, "http://127.0.0.1:1", "t", 3, "x"); err == nil {
		t.Fatal("expected error on invalid settings JSON")
	}
	if b, _ := os.ReadFile(p); string(b) != "{not json" {
		t.Fatal("invalid file must be left unchanged")
	}
}

func TestGatewayEnvInstallUninstall(t *testing.T) {
	p := filepath.Join(t.TempDir(), "settings.json")
	if err := os.WriteFile(p, []byte(`{"env":{"FOO":"1"},"model":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := InstallGatewayEnv(p, "http://claude-code@127.0.0.1:47822", "C:/ca.pem"); err != nil {
		t.Fatal(err)
	}
	if err := InstallGatewayEnv(p, "http://claude-code@127.0.0.1:47822", "C:/ca.pem"); err != nil {
		t.Fatal("not idempotent:", err)
	}
	px, cp := GatewayEnv(p)
	if px != "http://claude-code@127.0.0.1:47822" || cp != "C:/ca.pem" {
		t.Fatalf("%q %q", px, cp)
	}
	if err := UninstallGatewayEnv(p, "http://claude-code@127.0.0.1:47822", "C:/ca.pem"); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	if strings.Contains(string(b), "HTTPS_PROXY") || strings.Contains(string(b), "NO_PROXY") || !strings.Contains(string(b), `"FOO"`) {
		t.Fatalf("uninstall left/removed the wrong keys: %s", b)
	}
	// An older AgentV Shield URL for the same gateway is updated in place.
	_ = os.WriteFile(p, []byte(`{"env":{"HTTPS_PROXY":"http://claude-code@127.0.0.1:47822"}}`), 0o600)
	if err := InstallGatewayEnv(p, "http://claude-code:x@127.0.0.1:47822", "C:/ca.pem"); err != nil {
		t.Fatal("did not update our own older proxy URL:", err)
	}
	if px, _ := GatewayEnv(p); px != "http://claude-code:x@127.0.0.1:47822" {
		t.Fatal(px)
	}
	// A user's own proxy is never replaced.
	_ = os.WriteFile(p, []byte(`{"env":{"HTTPS_PROXY":"http://corp:8080"}}`), 0o600)
	if err := InstallGatewayEnv(p, "http://claude-code@127.0.0.1:47822", "C:/ca.pem"); err == nil {
		t.Fatal("replaced an existing user proxy")
	}
}

func TestPreToolUseTimeoutCoversPause(t *testing.T) {
	p := filepath.Join(t.TempDir(), "settings.json")
	if err := Install(p, "http://127.0.0.1:47821", "tok", 3, "/opt/agentv", 60); err != nil {
		t.Fatal(err)
	}
	if got := PreToolUseTimeout(p); got != 75 {
		t.Fatalf("PreToolUse timeout = %d, want 75", got)
	}
}

func TestSettingsLinkAndReadabilityKept(t *testing.T) {
	dir := t.TempDir()
	real, link := filepath.Join(dir, "dotfiles.json"), filepath.Join(dir, "settings.json")
	if err := os.WriteFile(real, []byte("\xef\xbb\xbf{\"statusLine\":\"a && b\"}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, link); err != nil {
		t.Skip("links are not available here: ", err)
	}
	s, err := readSettings(link)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeSettings(link, s); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Lstat(link); err != nil || st.Mode()&os.ModeSymlink == 0 {
		t.Error("the link was replaced by a file")
	}
	if b, _ := os.ReadFile(real); !strings.Contains(string(b), "a && b") {
		t.Errorf("rewritten as %s", b)
	}
}
