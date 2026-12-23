//go:build windows

package server

import (
	"errors"
	"fmt"
	"net"

	"golang.org/x/sys/windows"
)

func pipeHandle(c net.Conn) (windows.Handle, error) {
	f, ok := c.(interface{ Fd() uintptr })
	if !ok {
		return 0, errors.New("not a named pipe connection")
	}
	return windows.Handle(f.Fd()), nil
}

// processImage returns the full executable path of pid.
func processImage(pid uint32) (string, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return "", err
	}
	return windows.UTF16ToString(buf[:n]), nil
}

func processSID(pid uint32) (*windows.SID, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(h)
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		return nil, err
	}
	defer tok.Close()
	u, err := tok.GetTokenUser()
	if err != nil {
		return nil, err
	}
	return u.User.Sid.Copy()
}

// ClientPID returns the process at the other end of an admin pipe
// connection.
func ClientPID(c net.Conn) (uint32, error) {
	h, err := pipeHandle(c)
	if err != nil {
		return 0, err
	}
	var pid uint32
	if err := windows.GetNamedPipeClientProcessId(h, &pid); err != nil {
		return 0, err
	}
	return pid, nil
}

// ClientImage returns the executable of the process at the other end of an
// admin pipe connection.
func ClientImage(c net.Conn) (string, error) {
	pid, err := ClientPID(c)
	if err != nil {
		return "", err
	}
	return processImage(pid)
}

// verifyServer checks that the process serving the pipe runs as the current
// user, so the admin token is never sent to a pipe squatted by someone else.
func verifyServer(c net.Conn) error {
	h, err := pipeHandle(c)
	if err != nil {
		return err
	}
	var pid uint32
	if err := windows.GetNamedPipeServerProcessId(h, &pid); err != nil {
		return err
	}
	theirs, err := processSID(pid)
	if err != nil {
		return fmt.Errorf("cannot check the pipe's owner: %w", err)
	}
	tok := windows.GetCurrentProcessToken()
	me, err := tok.GetTokenUser()
	if err != nil {
		return err
	}
	if !windows.EqualSid(theirs, me.User.Sid) {
		return fmt.Errorf("the AgentV Shield pipe is served by another user's process (pid %d); refusing to connect", pid)
	}
	return nil
}
