//go:build !windows

package server

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
)

// AdminEndpoint returns the Unix socket path inside the 0700 data dir.
func AdminEndpoint(dataDir string) string {
	return filepath.Join(dataDir, "agentvd.sock")
}

// ListenAdmin creates the socket with 0600 permissions (directory is 0700).
func ListenAdmin(endpoint string) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(endpoint), 0o700); err != nil {
		return nil, err
	}
	if c, err := net.Dial("unix", endpoint); err == nil {
		c.Close()
		return nil, errors.New("another agentvd is already listening on " + endpoint)
	}
	_ = os.Remove(endpoint)
	l, err := net.Listen("unix", endpoint)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(endpoint, 0o600); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

func DialAdmin(ctx context.Context, endpoint string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "unix", endpoint)
}
