package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/agentv-dev/agentv-shield/daemon/client"
	"github.com/agentv-dev/agentv-shield/daemon/service"
	"github.com/agentv-dev/agentv-shield/internal/proctree"
)

// binDir is the folder this program (and its siblings) live in.
func binDir() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		exe = r
	}
	return filepath.Dir(exe), nil
}

func daemonUp(c *client.Client) bool { return c.Send("GET", "/v1/status", nil, nil) == nil }

// startDaemon launches the agentvd in dir and waits until it answers.
func startDaemon(dir string, c *client.Client) error {
	name := "agentvd"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	p := filepath.Join(dir, name)
	if _, err := os.Stat(p); err != nil {
		return fmt.Errorf("agentvd is missing from %s: run the installer again", dir)
	}
	ended := make(chan struct{})
	if os.Getenv("AGENTV_HOME") != "" || !service.StartRegistered(p) {
		cmd := exec.Command(p)
		detach(cmd)
		if err := cmd.Start(); err != nil {
			return err
		}
		go func() { _ = cmd.Wait(); close(ended) }()
	}
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if daemonUp(c) {
			return nil
		}
		select {
		case <-ended:
			// Someone else (the tray app, an update) may have started one
			// at the same moment; ours then ends, and that is fine.
			for i := 0; i < 20; i++ {
				if daemonUp(c) {
					return nil
				}
				time.Sleep(100 * time.Millisecond)
			}
			// Ask again, listening this time: a detached agentvd has no
			// output, and it will stop for the same reason.
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			b, _ := exec.CommandContext(ctx, p).CombinedOutput()
			return fmt.Errorf("agentvd could not start: %s", lastLine(string(b)))
		default:
		}
	}
	return errors.New("agentvd was started but does not answer; run `agentv daemon` to see why")
}

// lastLine returns the last thing a program said, without log noise.
func lastLine(s string) string {
	l := strings.Split(strings.TrimSpace(s), "\n")
	if t := strings.TrimSpace(l[len(l)-1]); t != "" {
		return strings.TrimPrefix(t, "agentvd: ")
	}
	return "no reason given; see `agentv daemon`"
}

func cmdStart() error {
	dir, err := binDir()
	if err != nil {
		return err
	}
	c, err := newClient()
	if err != nil {
		return err
	}
	if daemonUp(c) {
		fmt.Println("AgentV Shield is already running.")
	} else {
		if err := startDaemon(dir, c); err != nil {
			return err
		}
		fmt.Println("AgentV Shield is running.")
	}
	if t := service.TrayPath(dir); t != "" && !trayRunning(t) && hasDisplay() {
		if err := service.StartTray(t, false); err != nil {
			fmt.Fprintln(os.Stderr, "note: the tray app did not start:", err)
		}
	}
	return nil
}

// cmdStop ends AgentV Shield until the next login or `agentv start`.
func cmdStop() error {
	dir, err := binDir()
	if err != nil {
		return err
	}
	c, err := newClient()
	if err != nil {
		return err
	}
	up := daemonUp(c)
	if up {
		if err := c.Send("POST", "/v1/shutdown", map[string]string{"reason": "agentv stop"}, nil); err != nil {
			return err
		}
	}
	// Before the tray app notices and starts the service again.
	if t := service.TrayPath(dir); t != "" && trayRunning(t) {
		_ = exec.Command(t, "--quit").Run()
	}
	if up {
		if err := waitStopped(c); err != nil {
			return err
		}
	}
	fmt.Println("AgentV Shield is stopped: agents are not watched. It starts again at the next login, or with: agentv start")
	return nil
}

func cmdOpen(args []string) error {
	dir, err := binDir()
	if err != nil {
		return err
	}
	t := service.TrayPath(dir)
	if t == "" {
		return errors.New("this install has no tray app; see `agentv status` and `agentv events`")
	}
	if !hasDisplay() {
		return errors.New("no graphical session here; see `agentv status` and `agentv events`")
	}
	a := []string{"--show"}
	if len(args) > 0 {
		switch args[0] {
		case "overview", "activity", "sessions", "rules", "settings":
			a = append(a, args[0])
		default:
			return fmt.Errorf("unknown view %q (overview, activity, sessions, rules, settings)", args[0])
		}
	}
	if c, err := newClient(); err == nil && !daemonUp(c) {
		if err := startDaemon(dir, c); err != nil {
			return err
		}
	}
	return service.StartTray(t, trayRunning(t), a...)
}

func hasDisplay() bool {
	return runtime.GOOS != "linux" || os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != ""
}

// trayRunning reports whether the tray app at path is running. After an
// update the old one runs from "<path>.old".
func trayRunning(path string) bool {
	ps, err := proctree.List()
	if err != nil {
		return false
	}
	same := func(a, b string) bool {
		if runtime.GOOS == "windows" {
			return strings.EqualFold(a, b)
		}
		return a == b
	}
	for _, p := range ps {
		// Linux cuts process names at 15 characters; this one has 11.
		if !strings.HasPrefix(strings.ToLower(p.Name), "agentv-tray") {
			continue
		}
		exe := strings.TrimSuffix(proctree.Describe(p).Exe, " (deleted)")
		if same(exe, path) || same(exe, path+".old") {
			return true
		}
	}
	return false
}

// restartTray replaces a running tray app after an update: agentvd accepts
// Pause decisions only from the installed program, not its renamed copy.
func restartTray(dir string, was bool) {
	t := service.TrayPath(dir)
	if t == "" || !was {
		return
	}
	_ = exec.Command(t, "--quit").Run()
	for i := 0; i < 50 && trayRunning(t); i++ {
		time.Sleep(100 * time.Millisecond)
	}
	if err := service.StartTray(t, false); err != nil {
		fmt.Fprintln(os.Stderr, "note: could not restart the tray app:", err)
		return
	}
	fmt.Println("Restarted the tray app.")
}

var commands = []string{"open", "status", "events", "doctor", "setup", "unsetup", "run", "export", "rules", "start", "stop", "update", "uninstall",
	"ca", "mcp", "verify", "team", "daemon", "service", "version", "help"}

// closest suggests a command for a typo (at most two edits away).
func closest(s string) string {
	best, at := "", 3
	for _, c := range commands {
		if d := distance(strings.ToLower(s), c); d < at && d < len(c)-1 {
			best, at = c, d
		}
	}
	return best
}

func distance(a, b string) int {
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur := make([]int, len(b)+1)
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(b)]
}
