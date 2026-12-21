package proctree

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
