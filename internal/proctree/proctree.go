// Package proctree follows the process tree of a command AgentV Shield
// launched (`agentv run`): every descendant, its command line and,
// where the OS allows, its exit code. It samples the process table, so a
// process that starts and exits between two samples (well under the
// interval) can be missed; OS-level capture (ETW / eBPF / Endpoint
// Security, milestone 7) closes that gap.
package proctree

import (
	"context"
	"sync"
	"time"
)

// Proc is one process in the tree.
type Proc struct {
	PID     uint32
	PPID    uint32
	Name    string // executable base name
	Exe     string // full path, when readable
	Cmdline string // when readable
	Born    int64  // start time, comparable between processes; 0 where not read (Windows and macOS set it)
	TTY     int    // controlling terminal, 0 when none (Linux, macOS)
	Seen    time.Time
}

// Exit reports a process that ended.
type Exit struct {
	Proc
	Code     int
	CodeKnow bool // false where the OS does not expose another process's exit code
}

// Tracker samples the descendants of Root.
type Tracker struct {
	Root     uint32
	Interval time.Duration
	OnStart  func(Proc)
	OnExit   func(Exit)

	known map[uint32]*tracked
	os    osState
	act   activity
	hot   int       // samples left to take after activity
	last  time.Time // last full sample
}

type tracked struct {
	Proc
	//lint:ignore U1000 the process handle is only used on Windows
	h osHandle
}

// Run samples until ctx is done, then reports remaining processes as
// exited when they are gone.
func (t *Tracker) Run(ctx context.Context) {
	if t.Interval <= 0 {
		t.Interval = 25 * time.Millisecond
	}
	t.known = map[uint32]*tracked{}
	tick := time.NewTicker(t.Interval)
	defer tick.Stop()
	defer t.act.close()
	for {
		t.tick()
		select {
		case <-ctx.Done():
			t.sample()
			t.closeAll()
			return
		case <-tick.C:
		}
	}
}

// A full sample reads the whole process table (milliseconds), so it is taken
// only when a process of the tree used enough CPU to have started another
// one, for a few samples after that, and every maxSkip regardless.
const (
	hotSamples = 2
	maxSkip    = 500 * time.Millisecond
	shareAge   = 20 * time.Millisecond
)

func (t *Tracker) tick() {
	if t.act.busy(t.Root, t.known) {
		t.hot = hotSamples
	}
	if t.hot == 0 && time.Since(t.last) < maxSkip {
		t.exits(nil)
		return
	}
	if t.hot > 0 {
		t.hot--
	}
	t.sample()
}

// shared is the latest process list. Several followed agents sample at the
// same time; one read serves them all.
var shared struct {
	sync.Mutex
	procs []Proc
	at    time.Time
}

func recentList(maxAge time.Duration) ([]Proc, error) {
	shared.Lock()
	defer shared.Unlock()
	if shared.procs != nil && time.Since(shared.at) < maxAge {
		return shared.procs, nil
	}
	at := time.Now()
	ps, err := osState{}.list()
	if err != nil {
		return nil, err
	}
	shared.procs, shared.at = ps, at
	return ps, nil
}

func (t *Tracker) sample() {
	t.last = time.Now()
	procs, err := recentList(shareAge)
	if err != nil {
		return
	}
	// Descendants: any process whose parent is the root or already known.
	// Known processes stay tracked even if re-parented after their parent exits.
	byParent := map[uint32][]Proc{}
	present := map[uint32]bool{}
	for _, p := range procs {
		byParent[p.PPID] = append(byParent[p.PPID], p)
		present[p.PID] = true
	}
	queue := []uint32{t.Root}
	for _, k := range t.known {
		queue = append(queue, k.PID)
	}
	visited := map[uint32]bool{}
	for len(queue) > 0 {
		pid := queue[0]
		queue = queue[1:]
		if visited[pid] {
			continue
		}
		visited[pid] = true
		for _, c := range byParent[pid] {
			if c.PID == t.Root || c.PID == 0 {
				continue
			}
			if _, ok := t.known[c.PID]; !ok {
				tr := &tracked{Proc: c}
				tr.Seen = time.Now()
				t.os.details(tr)
				t.known[c.PID] = tr
				if t.OnStart != nil {
					t.OnStart(tr.Proc)
				}
			}
			queue = append(queue, c.PID)
		}
	}
	t.exits(present)
}

// exits reports ended processes. Without a process list (nil), only those
// whose end the OS tells us directly are found.
func (t *Tracker) exits(present map[uint32]bool) {
	for pid, tr := range t.known {
		if code, ok, gone := t.os.exited(tr, present == nil || present[pid]); gone {
			delete(t.known, pid)
			if t.OnExit != nil {
				t.OnExit(Exit{Proc: tr.Proc, Code: code, CodeKnow: ok})
			}
		}
	}
}

func (t *Tracker) closeAll() {
	for _, tr := range t.known {
		t.os.release(tr)
	}
}
