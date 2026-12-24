//go:build darwin

package server

import (
	"errors"
	"fmt"
	"net"
	"os"

	"golang.org/x/sys/unix"

	"github.com/agentv-dev/agentv-shield/internal/proctree"
)

// ClientPID returns the peer of a Unix socket connection (LOCAL_PEERPID).
func ClientPID(c net.Conn) (uint32, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return 0, errors.New("not a unix socket connection")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, err
	}
	var pid int
	var cred *unix.Xucred
	var perr, cerr error
	if err := raw.Control(func(fd uintptr) {
		pid, perr = unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
		cred, cerr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if err := errors.Join(perr, cerr); err != nil {
		return 0, err
	}
	if int(cred.Uid) != os.Getuid() {
		return 0, fmt.Errorf("peer runs as uid %d", cred.Uid)
	}
	if pid <= 0 {
		return 0, errors.New("the caller has already exited")
	}
	return uint32(pid), nil
}

// ClientImage returns the program of the peer, as the kernel knows it.
func ClientImage(c net.Conn) (string, error) {
	pid, err := ClientPID(c)
	if err != nil {
		return "", err
	}
	exe := proctree.Describe(proctree.Proc{PID: pid}).Exe
	if exe == "" {
		return "", fmt.Errorf("process %d cannot be read", pid)
	}
	return exe, nil
}
