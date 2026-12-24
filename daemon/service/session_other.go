//go:build !windows

package service

import (
	"os/exec"
	"syscall"
)

// newSession keeps the app running when the terminal it was opened from closes.
func newSession(c *exec.Cmd) { c.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }
