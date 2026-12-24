//go:build !windows && !linux && !darwin

package server

import (
	"errors"
	"net"
)

// ClientPID is not available on this platform.
func ClientPID(c net.Conn) (uint32, error) {
	return 0, errors.ErrUnsupported
}

// ClientImage is not available on this platform (the socket lives in a
// 0700 directory, so only the user's own processes can connect).
func ClientImage(c net.Conn) (string, error) {
	return "", errors.ErrUnsupported
}
