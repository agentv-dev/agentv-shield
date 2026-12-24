package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// installed describes program files put there by our own install script. A
// package manager's files are left to the package manager.
type installed struct {
	remove []string // files, and on macOS the app bundle
	dir    string   // removed when empty; "" if it is a shared folder
}

// ourInstall lists the program files to remove for a copy running from dir,
// or nil when the install script did not put it there.
func ourInstall(goos, dir, home, local, roaming string) *installed {
	names := func(ext string) (out []string) {
		for _, n := range []string{"agentvd", "agentv-tray", "agentv-sensor", "agentv"} {
			out = append(out, filepath.Join(dir, n+ext), filepath.Join(dir, n+ext+".old"))
		}
		return out
	}
	switch {
	case goos == "windows" && local != "" && strings.EqualFold(dir, filepath.Join(local, "Programs", "AgentVShield")):
		lnk := filepath.Join(roaming, "Microsoft", "Windows", "Start Menu", "Programs", "AgentV Shield.lnk")
		return &installed{remove: append(names(".exe"), lnk), dir: dir}
	case goos == "darwin" && strings.HasSuffix(filepath.ToSlash(dir), "/AgentV Shield.app/Contents/MacOS"):
		return &installed{remove: []string{filepath.Join(home, ".local", "bin", "agentv"), filepath.Dir(filepath.Dir(dir))}}
	case goos != "windows" && home != "" && dir == filepath.Join(home, ".local", "bin"):
		return &installed{remove: names("")}
	}
	return nil
}

func currentInstall() *installed {
	dir, err := binDir()
	if err != nil {
		return nil
	}
	home, _ := os.UserHomeDir()
	in := ourInstall(runtime.GOOS, dir, home, os.Getenv("LOCALAPPDATA"), os.Getenv("APPDATA"))
	if in == nil {
		return nil
	}
	found := in.remove[:0]
	for _, p := range in.remove {
		st, err := os.Lstat(p)
		if err != nil {
			continue
		}
		// The macOS command is a link into the app; anything else of that
		// name is not ours.
		if runtime.GOOS == "darwin" && in.dir == "" && strings.HasSuffix(dir, "/Contents/MacOS") && !st.IsDir() {
			if to, err := os.Readlink(p); err != nil || filepath.Dir(to) != dir {
				continue
			}
		}
		found = append(found, p)
	}
	in.remove = found
	return in
}

func (in *installed) delete() error {
	var errs []error
	for _, p := range in.remove {
		errs = append(errs, removeProgram(p))
	}
	if in.dir != "" {
		errs = append(errs, dropFromUserPath(in.dir))
		_ = os.Remove(in.dir) // only when nothing else is in it
	}
	return errors.Join(errs...)
}

// removeProgram deletes a file that may still be closing. Windows cannot
// delete the program that is running this, so that one is moved to the
// temporary folder.
func removeProgram(p string) error {
	var err error
	for i := 0; i < 12; i++ {
		if err = os.RemoveAll(p); err == nil {
			return nil
		}
		if runtime.GOOS == "windows" && i >= 2 {
			if os.Rename(p, filepath.Join(os.TempDir(), "agentv-removed-"+time.Now().Format("150405.000000")+".exe")) == nil {
				return nil
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	return err
}

// withoutPathEntry returns a PATH value without dir.
func withoutPathEntry(path, dir string) string {
	var keep []string
	for _, e := range strings.Split(path, ";") {
		if !strings.EqualFold(strings.TrimRight(e, `\`), strings.TrimRight(dir, `\`)) {
			keep = append(keep, e)
		}
	}
	return strings.Join(keep, ";")
}
