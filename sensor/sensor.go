// Package sensor turns OS-level events (Windows ETW today) into AgentV Shield
// events: file opens of sensitive paths by processes that belong to a
// coding agent. It complements the unprivileged process watcher, which
// cannot see file reads or processes shorter than its sampling interval.
package sensor

import (
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/agentv-dev/agentv-shield/adapters/agentwatch"
	"github.com/agentv-dev/agentv-shield/internal/proctree"
)

// Proc is a tracked process that belongs to an agent.
type Proc struct {
	Agent   string
	RootPID uint32
	Image   string
}

// Tracker knows which processes belong to which agent.
type Tracker struct {
	mu    sync.Mutex
	procs map[uint32]Proc
	gone  map[uint32]time.Time
	self  func(image string) bool
}

// NewTracker seeds from a process list. self reports AgentV Shield's own
// executables, which are never tracked.
func NewTracker(list []proctree.Proc, self func(string) bool) *Tracker {
	t := &Tracker{procs: map[uint32]Proc{}, gone: map[uint32]time.Time{}, self: self}
	byPID := map[uint32]proctree.Proc{}
	for _, p := range list {
		byPID[p.PID] = p
	}
	var resolve func(p proctree.Proc, depth int) (Proc, bool)
	resolve = func(p proctree.Proc, depth int) (Proc, bool) {
		if depth > 64 || t.self(p.Exe+p.Name) {
			return Proc{}, false
		}
		if a := agentwatch.Detect(p); a != "" {
			return Proc{Agent: a, RootPID: p.PID, Image: p.Exe}, true
		}
		if parent, ok := byPID[p.PPID]; ok && p.PPID != p.PID {
			if r, ok := resolve(parent, depth+1); ok {
				return Proc{Agent: r.Agent, RootPID: r.RootPID, Image: p.Exe}, true
			}
		}
		return Proc{}, false
	}
	for _, p := range list {
		if r, ok := resolve(p, 0); ok {
			t.procs[p.PID] = r
		}
	}
	return t
}

// Started records a new process. describe fills in the command line (used
// to recognise agents run by an interpreter) and is called only when the
// parent is not already an agent process.
func (t *Tracker) Started(pid, ppid uint32, image string, describe func(proctree.Proc) proctree.Proc) {
	if t.self(image) {
		return
	}
	t.mu.Lock()
	parent, ok := t.procs[ppid]
	t.mu.Unlock()
	p := proctree.Proc{PID: pid, PPID: ppid, Name: filepath.Base(image), Exe: image}
	var r Proc
	if ok {
		r = Proc{Agent: parent.Agent, RootPID: parent.RootPID, Image: image}
	} else {
		if describe != nil {
			p = describe(p)
		}
		a := agentwatch.Detect(p)
		if a == "" {
			return
		}
		r = Proc{Agent: a, RootPID: pid, Image: image}
	}
	t.mu.Lock()
	t.procs[pid] = r
	t.mu.Unlock()
}

// Stopped forgets a process a little later: its last file events may
// still be in flight. PIDs are reused, so it cannot be kept for long.
func (t *Tracker) Stopped(pid uint32) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.procs[pid]; ok {
		t.gone[pid] = time.Now()
	}
	for p, at := range t.gone {
		if time.Since(at) > 3*time.Second {
			delete(t.procs, p)
			delete(t.gone, p)
		}
	}
}

// Lookup returns the agent a process belongs to.
func (t *Tracker) Lookup(pid uint32) (Proc, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	p, ok := t.procs[pid]
	return p, ok
}

// Len is the number of tracked processes.
func (t *Tracker) Len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.procs)
}

// Interesting is a cheap filter applied to every file open by an agent
// process, so that only paths the rules care about are sent to agentvd.
func Interesting(path, home, dataDir string) bool {
	p := strings.ToLower(filepath.ToSlash(path))
	h := strings.ToLower(filepath.ToSlash(home))
	if dataDir != "" && strings.HasPrefix(p, strings.ToLower(filepath.ToSlash(dataDir))+"/") {
		return true
	}
	base := p[strings.LastIndex(p, "/")+1:]
	if strings.HasPrefix(base, ".env") || strings.HasPrefix(base, "id_rsa") || strings.HasPrefix(base, "id_ed25519") || strings.HasPrefix(base, "id_ecdsa") {
		return true
	}
	switch filepath.Ext(base) {
	case ".pem", ".key", ".p12", ".pfx", ".kdbx", ".keychain", ".keychain-db", ".ppk":
		return true
	}
	switch base {
	case ".npmrc", ".pypirc", ".netrc", "_netrc", ".git-credentials", "credentials.db", "access_tokens.db", "login data", "cookies", "key4.db", "logins.json":
		return true
	}
	for _, d := range []string{"/.ssh/", "/.aws/", "/.kube/", "/.docker/", "/.config/gcloud/", "/.azure/", "/appdata/roaming/gcloud/", "/appdata/roaming/microsoft/credentials/", "/appdata/local/microsoft/credentials/", "/appdata/roaming/microsoft/protect/"} {
		if strings.HasPrefix(p, h+d) {
			return true
		}
	}
	return false
}

// Disposition reads NtCreateFile's CreateDisposition from CreateOptions
// (high byte) and reports whether the open creates or overwrites the file
// and whether it is a directory.
func Disposition(createOptions uint32) (write, dir bool) {
	const fileDirectoryFile = 0x1
	return createOptions>>24 != 1, createOptions&fileDirectoryFile != 0
}

// Dedupe drops repeats of the same (pid, path) within a window.
type Dedupe struct {
	mu   sync.Mutex
	seen map[string]time.Time
	win  time.Duration
}

// NewDedupe returns a deduper with the given window.
func NewDedupe(win time.Duration) *Dedupe { return &Dedupe{seen: map[string]time.Time{}, win: win} }

// First reports whether key was not seen within the window.
func (d *Dedupe) First(key string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	if at, ok := d.seen[key]; ok && now.Sub(at) < d.win {
		return false
	}
	d.seen[key] = now
	if len(d.seen) > 4096 {
		for k, at := range d.seen {
			if now.Sub(at) > d.win {
				delete(d.seen, k)
			}
		}
	}
	return true
}

// DevicePaths converts NT device paths (\Device\HarddiskVolume3\x) to
// drive paths (C:\x) using a device-to-drive map.
type DevicePaths map[string]string // lower-case device prefix -> "C:"

// ToDOS converts p, or returns it unchanged when no device matches.
func (m DevicePaths) ToDOS(p string) string {
	lp := strings.ToLower(p)
	best := ""
	for dev := range m {
		if strings.HasPrefix(lp, dev) && (len(lp) == len(dev) || lp[len(dev)] == '\\') && len(dev) > len(best) {
			best = dev
		}
	}
	if best == "" {
		return p
	}
	return m[best] + p[len(best):]
}
