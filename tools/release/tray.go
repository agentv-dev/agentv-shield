package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"text/template"
)

// trayFlag collects -tray os-arch=path. The tray app is Rust with a native
// web view, so each platform builds its own and passes it in.
type trayFlag map[string]string

func (f trayFlag) String() string { return "" }

func (f trayFlag) Set(v string) error {
	plat, path, ok := strings.Cut(v, "=")
	if !ok || path == "" {
		return errors.New("want os-arch=path")
	}
	for _, t := range targets {
		if plat == t.os+"-"+t.arch {
			f[plat] = path
			return nil
		}
	}
	return errors.New("unknown platform " + plat)
}

func copyFile(dst, src string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, b, 0o755)
}

// minMacOS is the oldest macOS the Go runtime supports (Go 1.27).
const minMacOS = "13.0"

// macAppFiles writes the Info.plist and icon of the macOS app bundle to dir.
func macAppFiles(dir, version string) ([]string, error) {
	t, err := template.ParseFiles(filepath.Join(tmplDir, "Info.plist.tmpl"))
	if err != nil {
		return nil, err
	}
	short, _, _ := strings.Cut(version, "-") // Apple allows digits and dots only
	plist := filepath.Join(dir, "Info.plist")
	f, err := os.Create(plist)
	if err != nil {
		return nil, err
	}
	if err := errors.Join(t.Execute(f, map[string]string{"Short": short, "MinMacOS": minMacOS}), f.Close()); err != nil {
		return nil, err
	}
	icon := filepath.Join(dir, "icon.icns")
	return []string{plist, icon}, copyFile(icon, "desktop/src-tauri/icons/icon.icns")
}

// appendTrayNotices adds the licences of the tray app's Rust dependencies.
func appendTrayNotices(notices, tmp string) error {
	c := exec.Command("go", "run", "./tools/notices", "-cargo", "desktop/src-tauri", "-title", "AgentV Shield tray app", "-deny-gpl", "-out", tmp)
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	if err := c.Run(); err != nil {
		return err
	}
	b, err := os.ReadFile(tmp)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(notices, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(append([]byte("\n\n"), b...)); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

var lockPkg = regexp.MustCompile(`(?m)^name = "([^"]+)"\nversion = "([^"]+)"\nsource = `)

// lockedCrates lists third-party crates in Cargo.lock (all platforms).
func lockedCrates(path string) ([][2]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out [][2]string
	for _, m := range lockPkg.FindAllStringSubmatch(strings.ReplaceAll(string(b), "\r\n", "\n"), -1) {
		out = append(out, [2]string{m[1], m[2]})
	}
	if len(out) == 0 {
		return nil, errors.New(path + ": no crates found")
	}
	return out, nil
}
