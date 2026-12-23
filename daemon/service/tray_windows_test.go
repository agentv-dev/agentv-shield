package service

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows/registry"
)

// Uses registry keys and a folder of its own, never the user's.
func TestTrayRegistration(t *testing.T) {
	const root = `Software\AgentVShieldTest`
	oldRun, oldApp, oldLink := runKey, trayAppKey, startMenuLink
	runKey, trayAppKey, startMenuLink = root+`\Run`, root+`\App`, filepath.Join(t.TempDir(), "x.lnk")
	t.Cleanup(func() {
		_ = registry.DeleteKey(registry.CURRENT_USER, runKey)
		_ = registry.DeleteKey(registry.CURRENT_USER, trayAppKey)
		_ = registry.DeleteKey(registry.CURRENT_USER, root)
		runKey, trayAppKey, startMenuLink = oldRun, oldApp, oldLink
	})
	get := func(key, name string) string {
		k, err := registry.OpenKey(registry.CURRENT_USER, key, registry.QUERY_VALUE)
		if err != nil {
			return ""
		}
		defer k.Close()
		v, _, _ := k.GetStringValue(name)
		return v
	}
	if err := os.WriteFile(startMenuLink, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := InstallTray(`C:\a b\agentv-tray.exe`); err != nil {
		t.Fatal(err)
	}
	if got := get(runKey, trayRunValue); got != `"C:\a b\agentv-tray.exe"` {
		t.Fatalf("run value %q", got)
	}
	if got := get(trayAppKey, "DisplayName"); got != "AgentV Shield" {
		t.Fatalf("app name %q", got)
	}
	for i := 0; i < 2; i++ { // removing twice is fine
		if err := UninstallTray(); err != nil {
			t.Fatal(err)
		}
	}
	if get(runKey, trayRunValue) != "" || get(trayAppKey, "DisplayName") != "" {
		t.Fatal("registration left behind")
	}
	if _, err := os.Stat(startMenuLink); err == nil {
		t.Fatal("Start menu entry left behind")
	}
}
