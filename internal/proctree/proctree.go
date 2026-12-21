// Package proctree follows the process tree of a command AgentV Shield
// launched (`agentv run`): every descendant, its command line and,
// where the OS allows, its exit code. It samples the process table, so a
// process that starts and exits between two samples (well under the
// interval) can be missed; OS-level capture (ETW / eBPF / Endpoint
// Security, milestone 7) closes that gap.
package proctree

import (
	"context"
	"time"
)

// Proc is one process in the tree.
type Proc struct {
	PID     uint32
	PPID    uint32
	Name    string // executable base name
	Exe     string // full path, when readable
	Cmdline string // when readable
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
	for {
		t.sample()
		select {
		case <-ctx.Done():
			t.sample()
			t.closeAll()
			return
		case <-tick.C:
		}
	}
}

func (t *Tracker) sample() {
	procs, err := t.os.list()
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
	for pid, tr := range t.known {
		if code, ok, gone := t.os.exited(tr, present[pid]); gone {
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
