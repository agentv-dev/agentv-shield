package service

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// TrayAppID identifies the tray app to the desktop. Windows shows no
// notification from an app whose ID is not registered.
const TrayAppID = "dev.agentv.desktop"

// TrayPath returns the tray app next to agentvd in dir, or "" when this
// install has none (ARM builds for Windows and Linux do not include it yet).
func TrayPath(dir string) string {
	n := "agentv-tray"
	if runtime.GOOS == "windows" {
		n += ".exe"
	}
	p := filepath.Join(dir, n)
	if st, err := os.Stat(p); err != nil || !st.Mode().IsRegular() {
		return ""
	}
	return p
}

// InstallTray starts the tray app at login and registers it for
// notifications.
func InstallTray(exe string) error {
	switch runtime.GOOS {
	case "windows":
		return installTrayWindows(exe)
	case "linux":
		for _, p := range trayDesktopFiles() {
			if err := writeFile(p, desktopEntry(exe, strings.Contains(p, "applications"))); err != nil {
				return err
			}
		}
		return nil
	case "darwin":
		p, err := agentPath(trayLabel)
		if err != nil {
			return err
		}
		// Written, not loaded: `agentv start` opens the app now.
		return writeFile(p, launchAgent(trayLabel, exe, false))
	}
	return fmt.Errorf("the tray app is not available on %s yet", runtime.GOOS)
}

// UninstallTray removes everything InstallTray and the installer added.
func UninstallTray() error {
	switch runtime.GOOS {
	case "windows":
		return uninstallTrayWindows()
	case "darwin":
		return unloadAgent(trayLabel)
	}
	for _, p := range trayDesktopFiles() {
		if err := removeIfExists(p); err != nil {
			return err
		}
	}
	return nil
}

func trayDesktopFiles() []string {
	home, err := os.UserHomeDir()
	if err != nil || runtime.GOOS != "linux" {
		return nil
	}
	return []string{
		filepath.Join(home, ".config", "autostart", "agentv-tray.desktop"),
		filepath.Join(home, ".local", "share", "applications", "agentv-tray.desktop"),
	}
}

func desktopEntry(exe string, launcher bool) string {
	arg := ""
	if launcher {
		arg = " --show"
	}
	// Exec quoting (Desktop Entry spec): escape inside double quotes, and %.
	q := strings.NewReplacer(`\`, `\\\\`, `"`, `\\"`, "`", "\\\\`", `$`, `\\$`, `%`, `%%`).Replace(exe)
	return "[Desktop Entry]\nType=Application\nName=AgentV Shield\nComment=See and control what AI coding agents do\nExec=\"" + q + "\"" + arg + "\nTerminal=false\nCategories=Development;Security;\n"
}

// AppBundle returns the macOS app bundle exe belongs to, or "".
func AppBundle(exe string) string {
	b := filepath.Dir(filepath.Dir(filepath.Dir(exe)))
	if strings.HasSuffix(b, ".app") && filepath.Base(filepath.Dir(exe)) == "MacOS" {
		return b
	}
	return ""
}

// Reseal renews the app bundle's local signature after files in it were
// replaced. It does nothing outside macOS, or when the signature holds.
func Reseal(dir string) {
	b := AppBundle(filepath.Join(dir, "agentv-tray"))
	if runtime.GOOS != "darwin" || b == "" || run("codesign", "--verify", "--deep", b) == nil {
		return
	}
	_ = run("codesign", "--force", "--deep", "--sign", "-", b)
}

// StartTray launches the tray app; a running one is reused.
func StartTray(exe string, running bool, args ...string) error {
	c := exec.Command(exe, args...)
	if b := AppBundle(exe); runtime.GOOS == "darwin" && b != "" && !running {
		// Through the system, so that it gets its own name, icon and
		// notifications instead of the terminal's. A running one has to be
		// asked directly: `open` would drop the arguments.
		return run("open", append([]string{"-a", b, "--args"}, args...)...)
	}
	newSession(c)
	if err := c.Start(); err != nil {
		return err
	}
	return c.Process.Release()
}
