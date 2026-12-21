//go:build !windows && !linux

package server

import (
	"errors"
	"net"
)

// ClientImage is not available on this platform (the socket lives in a
// 0700 directory, so only the user's own processes can connect).
func ClientImage(c net.Conn) (string, error) {
	return "", errors.ErrUnsupported
}
