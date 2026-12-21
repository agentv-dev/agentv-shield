//go:build !windows

package sensor

import (
	"context"
	"errors"
	"os"
	"sync/atomic"

	"github.com/agentv-dev/agentv-shield/adapters/ingest"
)

// Stats are reported on exit.
type Stats struct {
	Events, FileOpens, Sent, Dropped atomic.Int64
}

// Run is not implemented on this OS yet (planned: Endpoint Security on
// macOS, fanotify/eBPF on Linux).
func Run(context.Context, string, string, *ingest.Client, *Stats) error {
	return errors.New("the OS sensor is only available on Windows so far; the unprivileged process watcher in agentvd still follows agents")
}

// Elevated reports whether this process runs as root.
func Elevated() bool { return os.Geteuid() == 0 }

// Home is the user's home folder.
func Home() string { h, _ := os.UserHomeDir(); return h }
