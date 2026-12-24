//go:build darwin

package proctree

import (
	"bytes"
	"encoding/binary"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// macOS: the process table through sysctl, and details through proc_info,
// the system call behind libproc. Neither needs privileges for the user's
// own processes.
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
		q := Proc{PID: uint32(p.Proc.P_pid), PPID: uint32(p.Eproc.Ppid), Name: unix.ByteSliceToString(p.Proc.P_comm[:]),
			Born: p.Proc.P_starttime.Sec*1e6 + int64(p.Proc.P_starttime.Usec)}
		if p.Eproc.Tdev != -1 { // NODEV: no controlling terminal
			q.TTY = int(p.Eproc.Tdev)
		}
		out = append(out, q)
	}
	return out, nil
}

// details asks the kernel for the program's path, and reads the arguments
// from the process's own memory (which the process can change).
func (osState) details(t *tracked) {
	if exe := pidPath(t.PID); exe != "" {
		t.Exe = exe
		t.Name = filepath.Base(exe)
	}
	b, err := unix.SysctlRaw("kern.procargs2", int(t.PID))
	if err != nil {
		return
	}
	args, _ := parseProcArgs(b)
	for i, a := range args {
		if a == "" || strings.ContainsAny(a, " \t'\"$`\\|&;<>()") {
			args[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
	}
	t.Cmdline = strings.Join(args, " ")
}

// parseProcArgs splits kern.procargs2: argc, the path given to exec, zero
// padding, argv, then the environment.
func parseProcArgs(b []byte) (argv, env []string) {
	if len(b) < 4 {
		return nil, nil
	}
	argc := int(binary.LittleEndian.Uint32(b[:4]))
	rest := b[4:]
	i := bytes.IndexByte(rest, 0)
	if i < 0 {
		return nil, nil
	}
	rest = bytes.TrimLeft(rest[i:], "\x00")
	for len(rest) > 0 {
		s := rest
		if j := bytes.IndexByte(rest, 0); j >= 0 {
			s, rest = rest[:j], rest[j+1:]
		} else {
			rest = nil
		}
		switch {
		case len(argv) < argc:
			argv = append(argv, string(s))
		case len(s) == 0:
			return argv, env // the end of the environment
		default:
			env = append(env, string(s))
		}
	}
	return argv, env
}

const (
	procCallPIDInfo   = 2    // PROC_INFO_CALL_PIDINFO
	procPIDPathInfo   = 11   // PROC_PIDPATHINFO
	procPIDVnodePath  = 9    // PROC_PIDVNODEPATHINFO
	procPathMax       = 4096 // PROC_PIDPATHINFO_MAXSIZE
	vnodePathInfoSize = 2352 // struct proc_vnodepathinfo: the working folder, then the root folder
	vnodeInfoSize     = 152  // struct vnode_info, in front of each path
	maxPathLen        = 1024 // MAXPATHLEN
)

func procInfo(pid uint32, flavor uintptr, buf []byte) (int, bool) {
	n, _, e := unix.Syscall6(unix.SYS_PROC_INFO, procCallPIDInfo, uintptr(pid), flavor, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	return int(n), e == 0
}

func pidPath(pid uint32) string {
	buf := make([]byte, procPathMax)
	if _, ok := procInfo(pid, procPIDPathInfo, buf); !ok {
		return ""
	}
	return unix.ByteSliceToString(buf)
}

// cwd returns the working folder of one of the user's own processes.
func cwd(pid uint32) string {
	buf := make([]byte, vnodePathInfoSize)
	if n, ok := procInfo(pid, procPIDVnodePath, buf); !ok || n < vnodeInfoSize+maxPathLen {
		return ""
	}
	return unix.ByteSliceToString(buf[vnodeInfoSize : vnodeInfoSize+maxPathLen])
}

// environ returns the named variables a process was started with. macOS
// hides the environment of its own system programs. Only the named ones are
// kept: the rest may hold secrets.
func environ(pid uint32, names []string) map[string]string {
	b, err := unix.SysctlRaw("kern.procargs2", int(pid))
	if err != nil {
		return nil
	}
	_, env := parseProcArgs(b)
	out := map[string]string{}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		for _, n := range names {
			if k == n {
				out[k] = v
			}
		}
	}
	return out
}

func (osState) exited(t *tracked, present bool) (int, bool, bool) { return 0, false, !present }

func (osState) release(*tracked) {}
