//go:build darwin

package proctree

import (
	"bytes"
	"encoding/binary"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// macOS: the process table through sysctl (no privileges needed for the
// list; arguments of other users' processes are not readable).
type osState struct{}

//lint:ignore U1000 kept for the shared tracked struct; handles are Windows-only
type osHandle = int

func (osState) list() ([]Proc, error) {
	ps, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return nil, err
	}
	out := make([]Proc, 0, len(ps))
	for i := range ps {
		p := &ps[i]
		out = append(out, Proc{PID: uint32(p.Proc.P_pid), PPID: uint32(p.Eproc.Ppid), Name: unix.ByteSliceToString(p.Proc.P_comm[:])})
	}
	return out, nil
}

// details reads kern.procargs2: argc, the executable path, then argv.
func (osState) details(t *tracked) {
	b, err := unix.SysctlRaw("kern.procargs2", int(t.PID))
	if err != nil || len(b) < 4 {
		return
	}
	argc := int(binary.LittleEndian.Uint32(b[:4]))
	rest := b[4:]
	i := bytes.IndexByte(rest, 0)
	if i < 0 {
		return
	}
	t.Exe = string(rest[:i])
	t.Name = filepath.Base(t.Exe)
	rest = bytes.TrimLeft(rest[i:], "\x00")
	var args []string
	for len(args) < argc && len(rest) > 0 {
		j := bytes.IndexByte(rest, 0)
		if j < 0 {
			j = len(rest)
		}
		a := string(rest[:j])
		if a == "" || strings.ContainsAny(a, " \t'\"$`\\|&;<>()") {
			a = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
		args = append(args, a)
		if j == len(rest) {
			break
		}
		rest = rest[j+1:]
	}
	t.Cmdline = strings.Join(args, " ")
}

func (osState) exited(t *tracked, present bool) (int, bool, bool) { return 0, false, !present }

func (osState) release(*tracked) {}

// Reading another process's working folder needs proc_pidinfo (cgo); not
// available in this pure-Go build.
func cwd(uint32) string { return "" }
