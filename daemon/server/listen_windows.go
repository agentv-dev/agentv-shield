//go:build windows

package server

import (
	"context"
	"net"
	"os/user"
	"strings"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// AdminEndpoint returns the named pipe for the current user.
func AdminEndpoint(dataDir string) string {
	name := "user"
	if u, err := user.Current(); err == nil {
		name = strings.NewReplacer("\\", "-", "/", "-", " ", "_").Replace(u.Username)
	}
	return `\\.\pipe\agentv-` + name
}

// ListenAdmin opens the named pipe with a DACL granting access only to the
// current user's SID (protected: no inherited ACEs, no Everyone/Admins).
func ListenAdmin(endpoint string) (net.Listener, error) {
	tok := windows.GetCurrentProcessToken()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return nil, err
	}
	sid := tu.User.Sid.String()
	return winio.ListenPipe(endpoint, &winio.PipeConfig{
		SecurityDescriptor: "D:P(A;;GA;;;" + sid + ")",
		MessageMode:        false,
		InputBufferSize:    64 << 10,
		OutputBufferSize:   64 << 10,
	})
}

// DialAdmin connects to the admin pipe after checking it is served by a
// process of the current user.
func DialAdmin(ctx context.Context, endpoint string) (net.Conn, error) {
	c, err := winio.DialPipeContext(ctx, endpoint)
	if err != nil {
		return nil, err
	}
	if err := verifyServer(c); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}
