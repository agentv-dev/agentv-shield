// Package safepath guards the few places where agentvd opens a path that an
// agent, or a file in a repository, chose. Opening a network path such as
// \\host\share makes Windows sign in to that host, which hands it the
// user's NTLM hash; opening a pipe or device can block or have effects.
package safepath

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// ErrRefused is returned for paths that are not opened.
var ErrRefused = errors.New("path is a network share, device or not a regular file")

// Local reports whether p can be opened without contacting another machine
// or a device. WSL shares are served by this computer and are allowed.
func Local(p string) bool {
	if p == "" || strings.IndexByte(p, 0) >= 0 {
		return false
	}
	s := strings.ToLower(strings.ReplaceAll(p, "/", `\`))
	if !strings.HasPrefix(s, `\\`) && !strings.HasPrefix(s, `\??\`) {
		return true
	}
	if filepath.Separator == '/' {
		// "//x" is an ordinary local path outside Windows.
		return true
	}
	return strings.HasPrefix(s, `\\wsl$\`) || strings.HasPrefix(s, `\\wsl.localhost\`)
}

// ReadSmall reads a regular local file of at most max bytes.
func ReadSmall(p string, max int64) ([]byte, error) {
	if !Local(p) {
		return nil, ErrRefused
	}
	// Checked before opening: opening a FIFO would block.
	st, err := os.Stat(p)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > max {
		return nil, ErrRefused
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, ErrRefused
	}
	return b, nil
}
