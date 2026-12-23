//go:build windows

package proctree

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

var queryCycles = windows.NewLazySystemDLL("kernel32.dll").NewProc("QueryProcessCycleTime")

// spawnCycles is well below what starting a process costs the one that
// starts it: at least 3.5 million cycles measured, against a median of 0.08
// million per 50 ms for an idle Claude Code.
const spawnCycles = 600_000

// activity tells whether a tree used enough CPU to have started a process.
// Reading a counter takes about a microsecond per process.
type activity struct {
	root   windows.Handle
	opened bool
	last   map[uint32]uint64
}

func (a *activity) busy(root uint32, known map[uint32]*tracked) bool {
	if !a.opened {
		a.opened = true
		a.last = map[uint32]uint64{}
		a.root, _ = windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, root)
	}
	busy := a.moved(root, a.root)
	for pid, t := range known {
		if a.moved(pid, t.h) {
			busy = true
		}
	}
	for pid := range a.last {
		if _, ok := known[pid]; !ok && pid != root {
			delete(a.last, pid)
		}
	}
	return busy
}

// moved is true when the counter cannot be read: then nothing is skipped.
func (a *activity) moved(pid uint32, h windows.Handle) bool {
	var c uint64
	if h == 0 {
		return true
	}
	if r, _, _ := queryCycles.Call(uintptr(h), uintptr(unsafe.Pointer(&c))); r == 0 {
		return true
	}
	prev, seen := a.last[pid]
	// Each check stands alone: starting a process is one burst, and adding
	// up an idle agent's housekeeping would keep triggering samples.
	a.last[pid] = c
	return !seen || c-prev >= spawnCycles
}

func (a *activity) close() {
	if a.root != 0 {
		windows.CloseHandle(a.root)
		a.root = 0
	}
}
