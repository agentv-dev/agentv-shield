package daemon

import (
	"path/filepath"
	"runtime"
	"testing"
)

func TestTrayImage(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "bin")
	ok := []string{"agentv-tray", "agentv-desktop", "AgentV Shield"}
	if runtime.GOOS == "windows" {
		ok = []string{"agentv-tray.exe", "AgentV-Tray.EXE", "AgentV Shield.exe"}
	}
	for _, n := range ok {
		if !trayImage(filepath.Join(dir, n), dir) {
			t.Errorf("%s refused", n)
		}
	}
	for _, p := range []string{
		filepath.Join(dir, "agentv"),              // the CLI
		filepath.Join(dir, "powershell.exe"),      // a script
		filepath.Join(t.TempDir(), "agentv-tray"), // a copy elsewhere
		filepath.Join(dir, "sub", "agentv-tray"),
	} {
		if trayImage(p, dir) {
			t.Errorf("%s accepted", p)
		}
	}
}
