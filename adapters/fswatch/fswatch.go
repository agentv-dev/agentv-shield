// Package fswatch watches a short list of sensitive locations (credential
// folders, shell start-up files, AgentV Shield's own data) for changes.
//
// Unprivileged file notifications say what changed but not which process
// changed it, and they never report reads. A change made while a coding
// agent is running is attributed to that agent and marked as inferred;
// changes with no agent running are not reported (they are the user's).
// Reads of secrets are covered by the agents' hooks, the command parser
// and, for full fidelity, the optional privileged sensor.
package fswatch

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/fsnotify/fsnotify"
)

// Target is one watched location.
type Target struct {
	Path  string // a folder, or a file (its folder is watched, filtered by name)
	Kind  string // credentials | startup | agentv
	IsDir bool
}

// Change is one observed change.
type Change struct {
	Path string
	Kind string
	Op   string // create | write | remove | rename | chmod
	At   time.Time
}

// DefaultTargets lists the locations for a home folder.
func DefaultTargets(home, dataDir string) []Target {
	j := func(p ...string) string { return filepath.Join(append([]string{home}, p...)...) }
	t := []Target{
		{j(".ssh"), "credentials", true}, {j(".aws"), "credentials", true}, {j(".kube"), "credentials", true},
		{j(".docker"), "credentials", true}, {j(".config", "gcloud"), "credentials", true}, {j(".azure"), "credentials", true},
		{j(".npmrc"), "credentials", false}, {j(".pypirc"), "credentials", false}, {j(".netrc"), "credentials", false},
		{j(".git-credentials"), "credentials", false}, {j(".gitconfig"), "startup", false},
		{j(".bashrc"), "startup", false}, {j(".bash_profile"), "startup", false}, {j(".profile"), "startup", false},
		{j(".zshrc"), "startup", false}, {j(".zprofile"), "startup", false}, {j(".config", "fish", "config.fish"), "startup", false},
		{dataDir, "agentv", true},
	}
	switch runtime.GOOS {
	case "windows":
		t = append(t,
			Target{j("Documents", "PowerShell", "Microsoft.PowerShell_profile.ps1"), "startup", false},
			Target{j("Documents", "WindowsPowerShell", "Microsoft.PowerShell_profile.ps1"), "startup", false},
			Target{j("AppData", "Roaming", "Microsoft", "Windows", "Start Menu", "Programs", "Startup"), "startup", true})
	case "darwin":
		t = append(t, Target{j("Library", "LaunchAgents"), "startup", true})
	case "linux":
		t = append(t, Target{j(".config", "autostart"), "startup", true}, Target{j(".config", "systemd", "user"), "startup", true})
	}
	return t
}

// Watcher reports changes to Targets.
type Watcher struct {
	Targets  []Target
	OnChange func(Change)
	// Ignore drops changes AgentV Shield makes itself (e.g. its own database).
	Ignore func(path string) bool
}

// Run watches until ctx is done. Missing folders are re-checked every
// minute so a folder created later (e.g. ~/.aws) is picked up.
func (w *Watcher) Run(ctx context.Context) error {
	fw, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}
	defer fw.Close()
	dirs := map[string]bool{}    // folder -> watched
	files := map[string]Target{} // exact file path (lower on Windows) -> target
	dirKind := map[string]Target{}
	add := func() {
		for _, t := range w.Targets {
			dir := t.Path
			if !t.IsDir {
				dir = filepath.Dir(t.Path)
				files[key(t.Path)] = t
			} else {
				dirKind[key(t.Path)] = t
			}
			if dirs[key(dir)] {
				continue
			}
			if st, err := os.Stat(dir); err == nil && st.IsDir() && fw.Add(dir) == nil {
				dirs[key(dir)] = true
			}
		}
	}
	add()
	retry := time.NewTicker(time.Minute)
	defer retry.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-retry.C:
			add()
		case err := <-fw.Errors:
			_ = err
		case ev := <-fw.Events:
			p := ev.Name
			if w.Ignore != nil && w.Ignore(p) {
				continue
			}
			t, ok := files[key(p)]
			if !ok {
				t, ok = dirKind[key(filepath.Dir(p))]
			}
			if !ok || w.OnChange == nil {
				continue
			}
			w.OnChange(Change{Path: p, Kind: t.Kind, Op: opName(ev.Op), At: time.Now()})
		}
	}
}

func key(p string) string {
	p = filepath.Clean(p)
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.ToLower(p)
	}
	return p
}

func opName(op fsnotify.Op) string {
	switch {
	case op.Has(fsnotify.Create):
		return "create"
	case op.Has(fsnotify.Write):
		return "write"
	case op.Has(fsnotify.Remove):
		return "remove"
	case op.Has(fsnotify.Rename):
		return "rename"
	default:
		return "chmod"
	}
}
