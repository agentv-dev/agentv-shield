//go:build linux

package server

import (
	"errors"
	"fmt"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

// ClientImage returns the executable of the peer of a Unix socket
// connection (SO_PEERCRED + /proc/<pid>/exe).
func ClientImage(c net.Conn) (string, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return "", errors.New("not a unix socket connection")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return "", err
	}
	var cred *unix.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) { cred, cerr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }); err != nil {
		return "", err
	}
	if cerr != nil {
		return "", cerr
	}
	if int(cred.Uid) != os.Getuid() {
		return "", fmt.Errorf("peer runs as uid %d", cred.Uid)
	}
	return os.Readlink(fmt.Sprintf("/proc/%d/exe", cred.Pid))
}
