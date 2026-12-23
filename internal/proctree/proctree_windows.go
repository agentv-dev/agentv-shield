//go:build windows

package proctree

import (
	"path/filepath"
	"sync"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/windows"
)

type osState struct{}

type osHandle = windows.Handle

const stillActive = 259

// tableSize remembers how large the process table was.
var tableSize atomic.Uint32

// tables are reused: half a megabyte several times a second is a lot to
// allocate. Nothing in a returned Proc points into one.
var tables = sync.Pool{New: func() any { return new([]uint64) }}

// list reads the process table directly; a Toolhelp snapshot reads the same
// data and copies it once more through a file mapping.
func (osState) list() ([]Proc, error) {
	size := max(tableSize.Load(), 256<<10)
	bp := tables.Get().(*[]uint64)
	defer tables.Put(bp)
	for try := 0; ; try++ {
		if uint32(len(*bp)) < size/8 {
			*bp = make([]uint64, size/8) // uint64: aligned for the structs inside
		}
		buf := *bp
		var need uint32
		err := windows.NtQuerySystemInformation(windows.SystemProcessInformation, unsafe.Pointer(&buf[0]), size, &need)
		if err == windows.STATUS_INFO_LENGTH_MISMATCH && try < 8 {
			size = (max(need, size) + 64<<10) &^ 7
			continue
		}
		if err != nil {
			return nil, err
		}
		tableSize.Store(size)
		out := make([]Proc, 0, 512)
		for off := uintptr(0); ; {
			p := (*windows.SYSTEM_PROCESS_INFORMATION)(unsafe.Add(unsafe.Pointer(&buf[0]), off))
			out = append(out, Proc{PID: uint32(p.UniqueProcessID), PPID: uint32(p.InheritedFromUniqueProcessID), Name: p.ImageName.String(), Born: p.CreateTime})
			if p.NextEntryOffset == 0 {
				return out, nil
			}
			off += uintptr(p.NextEntryOffset)
		}
	}
}

// details opens the process (the open handle also stops its PID from being
// reused while we track it) and reads its image path and command line.
func (osState) details(t *tracked) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, t.PID)
	if err != nil {
		return
	}
	t.h = h
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) == nil {
		t.Exe = windows.UTF16ToString(buf[:n])
		t.Name = filepath.Base(t.Exe)
	}
	t.Cmdline = cmdline(h)
}

func cmdline(h windows.Handle) string {
	var size uint32
	_ = windows.NtQueryInformationProcess(h, windows.ProcessCommandLineInformation, nil, 0, &size)
	if size == 0 || size > 1<<20 {
		return ""
	}
	buf := make([]byte, size)
	if windows.NtQueryInformationProcess(h, windows.ProcessCommandLineInformation, unsafe.Pointer(&buf[0]), size, &size) != nil {
		return ""
	}
	us := (*windows.NTUnicodeString)(unsafe.Pointer(&buf[0]))
	if us.Buffer == nil || us.Length == 0 {
		return ""
	}
	return windows.UTF16ToString(unsafe.Slice(us.Buffer, us.Length/2))
}

func (osState) exited(t *tracked, present bool) (int, bool, bool) {
	if t.h == 0 {
		return 0, false, !present
	}
	var code uint32
	if windows.GetExitCodeProcess(t.h, &code) != nil || code == stillActive {
		return 0, false, false
	}
	windows.CloseHandle(t.h)
	t.h = 0
	return int(int32(code)), true, true
}

func (osState) release(t *tracked) {
	if t.h != 0 {
		windows.CloseHandle(t.h)
		t.h = 0
	}
}

// cwd reads the process's current directory from its PEB (same-user
// processes only: needs PROCESS_VM_READ).
func cwd(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_VM_READ, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	var pbi windows.PROCESS_BASIC_INFORMATION
	if windows.NtQueryInformationProcess(h, windows.ProcessBasicInformation, unsafe.Pointer(&pbi), uint32(unsafe.Sizeof(pbi)), nil) != nil || pbi.PebBaseAddress == nil {
		return ""
	}
	var peb windows.PEB
	if windows.ReadProcessMemory(h, uintptr(unsafe.Pointer(pbi.PebBaseAddress)), (*byte)(unsafe.Pointer(&peb)), unsafe.Sizeof(peb), nil) != nil || peb.ProcessParameters == nil {
		return ""
	}
	var pp windows.RTL_USER_PROCESS_PARAMETERS
	if windows.ReadProcessMemory(h, uintptr(unsafe.Pointer(peb.ProcessParameters)), (*byte)(unsafe.Pointer(&pp)), unsafe.Sizeof(pp), nil) != nil {
		return ""
	}
	us := pp.CurrentDirectory.DosPath
	if us.Buffer == nil || us.Length == 0 {
		return ""
	}
	buf := make([]uint16, us.Length/2)
	if windows.ReadProcessMemory(h, uintptr(unsafe.Pointer(us.Buffer)), (*byte)(unsafe.Pointer(&buf[0])), uintptr(us.Length), nil) != nil {
		return ""
	}
	s := windows.UTF16ToString(buf)
	if len(s) > 3 && s[len(s)-1] == '\\' {
		s = s[:len(s)-1]
	}
	return s
}
