// Package service registers agentvd to start at login as a user-level
// service: HKCU Run key (Windows), LaunchAgent (macOS), systemd --user (Linux).
// No administrator rights are needed on any platform.
package service

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
)

const label = "dev.agentv.agentvd"

// Install registers exe (absolute path to agentvd) to start at login.
func Install(exe string) (string, error) {
	exe, err := filepath.Abs(exe)
	if err != nil {
		return "", err
	}
	switch runtime.GOOS {
	case "windows":
		return installWindows(exe)
	case "darwin":
		home, _ := os.UserHomeDir()
		p := filepath.Join(home, "Library", "LaunchAgents", label+".plist")
		plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>%s</string>
  <key>ProgramArguments</key><array><string>%s</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ProcessType</key><string>Background</string>
</dict></plist>
`, label, exe)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return "", err
		}
		if err := os.WriteFile(p, []byte(plist), 0o644); err != nil {
			return "", err
		}
		return p, exec.Command("launchctl", "load", "-w", p).Run()
	default:
		home, _ := os.UserHomeDir()
		p := filepath.Join(home, ".config", "systemd", "user", "agentv.service")
		unit := fmt.Sprintf(`[Unit]
Description=AgentV Shield daemon

[Service]
ExecStart=%s
Restart=on-failure
NoNewPrivileges=true

[Install]
WantedBy=default.target
`, exe)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return "", err
		}
		if err := os.WriteFile(p, []byte(unit), 0o644); err != nil {
			return "", err
		}
		return p, exec.Command("systemctl", "--user", "enable", "--now", "agentv.service").Run()
	}
}

// Uninstall removes the login registration.
func Uninstall() error {
	switch runtime.GOOS {
	case "windows":
		return uninstallWindows()
	case "darwin":
		home, _ := os.UserHomeDir()
		p := filepath.Join(home, "Library", "LaunchAgents", label+".plist")
		_ = exec.Command("launchctl", "unload", "-w", p).Run()
		return removeIfExists(p)
	default:
		_ = exec.Command("systemctl", "--user", "disable", "--now", "agentv.service").Run()
		home, _ := os.UserHomeDir()
		return removeIfExists(filepath.Join(home, ".config", "systemd", "user", "agentv.service"))
	}
}

func removeIfExists(p string) error {
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
