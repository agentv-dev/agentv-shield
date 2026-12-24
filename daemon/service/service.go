// Package service registers agentvd to start at login as a user-level
// service: HKCU Run key (Windows), LaunchAgent (macOS), systemd --user (Linux).
// No administrator rights are needed on any platform.
package service

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	label     = "dev.agentv.agentvd"
	trayLabel = "dev.agentv.tray"
	unitName  = "agentv.service"
)

// Install registers exe (absolute path to agentvd) to start at login, and
// on macOS and Linux starts it.
func Install(exe string) (string, error) {
	exe, err := filepath.Abs(exe)
	if err != nil {
		return "", err
	}
	switch runtime.GOOS {
	case "windows":
		return installWindows(exe)
	case "darwin":
		p, err := agentPath(label)
		if err != nil {
			return "", err
		}
		return p, loadAgent(label, p, launchAgent(label, exe, true))
	default:
		p, err := unitPath()
		if err != nil {
			return "", err
		}
		if err := writeFile(p, systemdUnit(exe)); err != nil {
			return "", err
		}
		if err := errors.Join(run("systemctl", "--user", "daemon-reload"), run("systemctl", "--user", "enable", unitName)); err != nil {
			return p, err
		}
		// Not --now: an agentvd started by hand may be running already.
		return p, nil
	}
}

// Uninstall removes the login registration.
func Uninstall() error {
	switch runtime.GOOS {
	case "windows":
		return uninstallWindows()
	case "darwin":
		return unloadAgent(label)
	default:
		_ = run("systemctl", "--user", "disable", "--now", unitName)
		p, err := unitPath()
		if err != nil {
			return err
		}
		err = removeIfExists(p)
		_ = run("systemctl", "--user", "daemon-reload")
		return err
	}
}

// StartRegistered starts agentvd through the system's service manager when
// exe is the one registered there, so that it is restarted after a crash. It
// returns false when the caller has to start exe itself.
func StartRegistered(exe string) bool {
	switch runtime.GOOS {
	case "darwin":
		p, err := agentPath(label)
		if err != nil {
			return false
		}
		b, err := os.ReadFile(p)
		return err == nil && strings.Contains(string(b), "<string>"+xmlText(exe)+"</string>") && run("launchctl", "kickstart", guiDomain()+"/"+label) == nil
	case "linux":
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "systemctl", "--user", "show", "-p", "ExecStart", "--value", unitName).Output()
		if err != nil || !strings.Contains(string(out), "path="+exe+" ;") {
			return false
		}
		// Clears "start request repeated too quickly" after a crash loop.
		_ = run("systemctl", "--user", "reset-failed", unitName)
		return run("systemctl", "--user", "start", unitName) == nil
	}
	return false
}

func unitPath() (string, error) {
	h, err := os.UserHomeDir()
	return filepath.Join(h, ".config", "systemd", "user", unitName), err
}

func systemdUnit(exe string) string {
	// systemd splits on spaces and expands % and $.
	q := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `%`, `%%`, `$`, `$$`).Replace(exe)
	return `[Unit]
Description=AgentV Shield daemon

[Service]
ExecStart="` + q + `"
Restart=on-failure
NoNewPrivileges=true

[Install]
WantedBy=default.target
`
}

// ---------------------------------------------------------------- macOS

func agentPath(label string) (string, error) {
	h, err := os.UserHomeDir()
	return filepath.Join(h, "Library", "LaunchAgents", label+".plist"), err
}

func guiDomain() string { return fmt.Sprintf("gui/%d", os.Getuid()) }

func xmlText(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// launchAgent returns the property list that starts exe at login. A daemon
// is restarted when it crashes, but not when it was asked to stop.
func launchAgent(label, exe string, daemon bool) string {
	extra := "  <key>LimitLoadToSessionType</key><string>Aqua</string>\n  <key>ProcessType</key><string>Interactive</string>\n"
	if daemon {
		extra = "  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>\n  <key>ProcessType</key><string>Background</string>\n"
	}
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>` + label + `</string>
  <key>ProgramArguments</key><array><string>` + xmlText(exe) + `</string></array>
  <key>RunAtLoad</key><true/>
` + extra + `</dict></plist>
`
}

func loadAgent(label, path, plist string) error {
	if err := writeFile(path, plist); err != nil {
		return err
	}
	_ = run("launchctl", "bootout", guiDomain()+"/"+label)
	_ = run("launchctl", "enable", guiDomain()+"/"+label)
	// bootout returns before the old job is gone; until then bootstrap fails.
	var err error
	for i := 0; i < 20; i++ {
		if err = run("launchctl", "bootstrap", guiDomain(), path); err == nil {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("it is registered for the next login, but could not be started now: %w", err)
}

func unloadAgent(label string) error {
	p, err := agentPath(label)
	if err != nil {
		return err
	}
	_ = run("launchctl", "bootout", guiDomain()+"/"+label)
	return removeIfExists(p)
}

// ---------------------------------------------------------------- shared

func run(name string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		if s := strings.TrimSpace(string(out)); s != "" {
			return fmt.Errorf("%s %s: %s", name, args[0], s)
		}
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

func writeFile(p, s string) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	return os.WriteFile(p, []byte(s), 0o644)
}

func removeIfExists(p string) error {
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
