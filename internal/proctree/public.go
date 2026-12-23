package proctree

import "time"

// List returns every process on the machine (PID, parent, image name).
func List() ([]Proc, error) { return osState{}.list() }

// Describe fills in the image path and command line of p, where readable.
func Describe(p Proc) Proc {
	var s osState
	t := &tracked{Proc: p}
	s.details(t)
	s.release(t)
	return t.Proc
}

// Cwd returns the working folder of a process, or "" when it cannot be read
// (another user's process, or not supported on this OS).
func Cwd(pid uint32) string { return cwd(pid) }

// Alive reports whether pid is in the process table.
func Alive(pid uint32) bool {
	ps, err := recentList(250 * time.Millisecond)
	if err != nil {
		return true
	}
	for _, p := range ps {
		if p.PID == pid {
			return true
		}
	}
	return false
}
