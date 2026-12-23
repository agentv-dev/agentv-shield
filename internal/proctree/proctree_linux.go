//go:build linux

package proctree

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type osState struct{}

//lint:ignore U1000 kept for the shared tracked struct; handles are Windows-only
type osHandle = int

func (osState) list() ([]Proc, error) {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	var out []Proc
	for _, e := range ents {
		pid, err := strconv.ParseUint(e.Name(), 10, 32)
		if err != nil {
			continue
		}
		b, err := os.ReadFile("/proc/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		// pid (comm) state ppid ...; comm may contain spaces and parens.
		s := string(b)
		i, j := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
		if i < 0 || j < i {
			continue
		}
		f := strings.Fields(s[j+1:])
		if len(f) < 2 {
			continue
		}
		ppid, _ := strconv.ParseUint(f[1], 10, 32)
		tty := 0
		if len(f) > 4 { // state ppid pgrp session tty_nr
			tty, _ = strconv.Atoi(f[4])
		}
		out = append(out, Proc{PID: uint32(pid), PPID: uint32(ppid), Name: s[i+1 : j], TTY: tty})
	}
	return out, nil
}

func (osState) details(t *tracked) {
	base := "/proc/" + strconv.FormatUint(uint64(t.PID), 10)
	if exe, err := os.Readlink(base + "/exe"); err == nil {
		t.Exe = exe
		t.Name = filepath.Base(exe)
	}
	if b, err := os.ReadFile(base + "/cmdline"); err == nil {
		args := strings.Split(strings.TrimRight(string(b), "\x00"), "\x00")
		for i, a := range args {
			if a == "" || bytes.ContainsAny([]byte(a), " \t'\"$`\\|&;<>()") {
				args[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
			}
		}
		t.Cmdline = strings.Join(args, " ")
	}
}

// Exit codes of processes that are not our children are not readable.
func (osState) exited(t *tracked, present bool) (int, bool, bool) { return 0, false, !present }

func (osState) release(*tracked) {}

// environ returns the named variables a process was started with. Only
// these are kept: the rest may hold secrets.
func environ(pid uint32, names []string) map[string]string {
	b, err := os.ReadFile("/proc/" + strconv.FormatUint(uint64(pid), 10) + "/environ")
	if err != nil {
		return nil
	}
	out := map[string]string{}
	for _, kv := range strings.Split(string(b), "\x00") {
		k, v, _ := strings.Cut(kv, "=")
		for _, n := range names {
			if k == n {
				out[k] = v
			}
		}
	}
	return out
}

func cwd(pid uint32) string {
	s, _ := os.Readlink("/proc/" + strconv.FormatUint(uint64(pid), 10) + "/cwd")
	return s
}
