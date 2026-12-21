package daemon

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/agentv-dev/agentv-shield/daemon/server"
)

// trayNames are the executable names of the tray app (dev build, copied
// build, and the installed bundle).
var trayNames = []string{"agentv-tray", "agentv-desktop", "agentv shield"}

// trayOnlyDecider accepts Pause decisions only from the tray app installed
// next to agentvd. Any other process of the same user — including an agent
// trying to approve its own paused action through the admin API — is
// refused. Where the platform cannot name the peer process it is allowed
// and labelled "unverified".
func trayOnlyDecider() func(net.Conn) (string, error) {
	exe, _ := os.Executable()
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		exe = r
	}
	dir := filepath.Dir(exe)
	return func(c net.Conn) (string, error) {
		if c == nil {
			return "", errors.New("unknown caller")
		}
		img, err := server.ClientImage(c)
		if errors.Is(err, errors.ErrUnsupported) {
			return "tray (caller not verifiable on " + runtime.GOOS + ")", nil
		}
		if err != nil {
			return "", fmt.Errorf("cannot identify the caller: %w", err)
		}
		if r, err := filepath.EvalSymlinks(img); err == nil {
			img = r
		}
		if !trayImage(img, dir) {
			return "", fmt.Errorf("%s is not the AgentV Shield tray app in %s", filepath.Base(img), dir)
		}
		return "tray", nil
	}
}

func trayImage(img, dir string) bool {
	same := filepath.Dir(img) == dir
	base := filepath.Base(img)
	if runtime.GOOS == "windows" {
		same = strings.EqualFold(filepath.Dir(img), dir)
		base = strings.TrimSuffix(strings.ToLower(base), ".exe")
	}
	if !same {
		return false
	}
	for _, n := range trayNames {
		if strings.EqualFold(base, n) { // the macOS/Linux bundle is "AgentV Shield"
			return true
		}
	}
	return false
}
