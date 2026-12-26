package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/agentv-dev/agentv-shield/daemon"
	"github.com/agentv-dev/agentv-shield/daemon/client"
	"github.com/agentv-dev/agentv-shield/daemon/service"
	"github.com/agentv-dev/agentv-shield/internal/release"
	"github.com/agentv-dev/agentv-shield/internal/update"
)

func cmdUpdate(args []string) error {
	fs := flag.NewFlagSet("update", flag.ExitOnError)
	check := fs.Bool("check", false, "only say whether an update is available")
	channel := fs.String("channel", release.Channel, "stable | beta")
	base := fs.String("url", "", "release location (default: built in, or AGENTV_UPDATE_URL)")
	rollback := fs.Bool("rollback", false, "go back to the version before the last update")
	_ = fs.Parse(args)

	exe, err := os.Executable()
	if err != nil {
		return err
	}
	exe, _ = filepath.EvalSymlinks(exe)
	dir := filepath.Dir(exe)

	trayWas := trayRunning(trayFile(dir))
	if *rollback {
		if err := update.Rollback(dir); err != nil {
			return err
		}
		service.Reseal(dir)
		fmt.Println("Restored the previous version in", dir)
		restartDaemon(dir, "rollback")
		restartTray(dir, trayWas)
		return nil
	}
	if *base == "" {
		*base = os.Getenv("AGENTV_UPDATE_URL")
	}
	if *base == "" {
		*base = release.BaseURL
	}
	if *base == "" {
		return errors.New("this build has no release location: pass --url (development builds update from source)")
	}
	var pub []byte
	if release.PublicKey != "" {
		k, err := release.ParsePublic(release.PublicKey)
		if err != nil {
			return err
		}
		pub = k
	}
	o := update.Options{BaseURL: *base, Channel: *channel, Current: daemon.Version, Pub: pub, InstallDir: dir}
	ctx := context.Background()
	m, newer, err := update.Check(ctx, o)
	if err != nil {
		return err
	}
	if !newer {
		fmt.Printf("AgentV Shield %s is up to date (%s channel: %s).\n", daemon.Version, *channel, m.Version)
		return nil
	}
	fmt.Printf("Update available: %s → %s (%s channel, signed with key %s).\n", daemon.Version, m.Version, *channel, keyID(pub))
	if m.Notes != "" {
		fmt.Println("  " + m.Notes)
	}
	if *check {
		return nil
	}
	last := int64(-1)
	o.Progress = func(done, total int64) {
		if total <= 0 {
			return
		}
		if p := done * 10 / total; p != last { // one line for every 10%
			last = p
			fmt.Printf("  downloaded %d%% of %.1f MB\n", p*10, float64(total)/1e6)
		}
	}
	if err := update.Apply(ctx, o, m); err != nil {
		return err
	}
	service.Reseal(dir)
	fmt.Printf("Installed %s in %s. `agentv update --rollback` goes back.\n", m.Version, dir)
	restartDaemon(dir, "update to "+m.Version)
	restartTray(dir, trayWas)
	return nil
}

func trayFile(dir string) string {
	n := "agentv-tray"
	if runtime.GOOS == "windows" {
		n += ".exe"
	}
	return filepath.Join(dir, n)
}

func keyID(pub []byte) string {
	if len(pub) == 0 {
		return "none"
	}
	return release.KeyID(pub)
}

// restartDaemon stops a running agentvd and starts the one in dir.
func restartDaemon(dir, reason string) {
	c, err := client.New(dataDir())
	if err != nil {
		return
	}
	if err := c.Send("POST", "/v1/shutdown", map[string]string{"reason": reason}, nil); err != nil {
		if client.Refused(err) {
			fmt.Fprintln(os.Stderr, "note: agentvd was not restarted and still runs the old version:", err)
		}
		return // not running: it starts at next login (or `agentv daemon`)
	}
	for i := 0; i < 50; i++ {
		time.Sleep(100 * time.Millisecond)
		if c.Send("GET", "/v1/status", nil, nil) != nil {
			break
		}
	}
	if err := startDaemon(dir, c); err != nil {
		fmt.Fprintln(os.Stderr, "note: could not restart agentvd:", err)
		return
	}
	fmt.Println("Restarted agentvd.")
}

func mustPub() []byte {
	k, err := release.ParsePublic(release.PublicKey)
	if err != nil {
		return nil
	}
	return k
}
