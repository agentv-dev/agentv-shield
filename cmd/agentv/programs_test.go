package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOurInstall(t *testing.T) {
	home, local := filepath.Join("h", "me"), filepath.Join("h", "local")
	for _, c := range []struct {
		name, goos, dir string
		want            bool
	}{
		{"windows script", "windows", filepath.Join(local, "Programs", "AgentVShield"), true},
		{"windows msi", "windows", filepath.Join("Program Files", "AgentV Shield"), false},
		{"linux script", "linux", filepath.Join(home, ".local", "bin"), true},
		{"linux package", "linux", "/usr/bin", false},
		{"mac app", "darwin", filepath.Join(home, "Applications", "AgentV Shield.app", "Contents", "MacOS"), true},
		{"homebrew", "darwin", "/opt/homebrew/bin", false},
	} {
		in := ourInstall(c.goos, c.dir, home, local, "roaming")
		if (in != nil) != c.want {
			t.Errorf("%s: ours = %v, want %v", c.name, in != nil, c.want)
		}
		// Shared folders must never be removed themselves.
		if in != nil && c.goos == "linux" && in.dir != "" {
			t.Errorf("%s would remove the shared folder %s", c.name, in.dir)
		}
	}
	mac := ourInstall("darwin", filepath.Join(home, "Applications", "AgentV Shield.app", "Contents", "MacOS"), home, "", "")
	if got := filepath.Base(mac.remove[1]); got != "AgentV Shield.app" {
		t.Errorf("macOS removes %q", got)
	}
}

func TestDeleteKeepsOtherFiles(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"agentv", "other"} {
		if err := os.WriteFile(filepath.Join(dir, n), nil, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := (&installed{remove: []string{filepath.Join(dir, "agentv")}}).delete(); err != nil {
		t.Fatal(err)
	}
	if exists(filepath.Join(dir, "agentv")) || !exists(filepath.Join(dir, "other")) {
		t.Error("wrong files removed")
	}
}

func TestWithoutPathEntry(t *testing.T) {
	if got := withoutPathEntry(`C:\a;%USERPROFILE%\b;c:\x\agentvshield\;D:\z`, `C:\x\AgentVShield`); got != `C:\a;%USERPROFILE%\b;D:\z` {
		t.Error(got)
	}
}
