package main

import (
	"errors"
	"os"
	"os/exec"
	"regexp"
	"strings"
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
