package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"

	"github.com/agentv-dev/agentv-shield/adapters/claudecode"
	"github.com/agentv-dev/agentv-shield/daemon"
	"github.com/agentv-dev/agentv-shield/daemon/client"
	"github.com/agentv-dev/agentv-shield/daemon/config"
	"github.com/agentv-dev/agentv-shield/daemon/service"
	"github.com/agentv-dev/agentv-shield/proxy/ca"
	"github.com/agentv-dev/agentv-shield/proxy/mcp"
	"github.com/agentv-dev/agentv-shield/team"
)

// cmdUninstall undoes everything AgentV Shield changed outside its own data
// folder: agent hooks and gateway variables, MCP wrappers, the CA in the OS
// trust store and login start-up. With --purge it also deletes the data
// folder and keystore entries. Each step changes only what AgentV Shield
// itself wrote, and failures do not stop the remaining steps.
func cmdUninstall(args []string) error {
	fs := flag.NewFlagSet("uninstall", flag.ExitOnError)
	dry := fs.Bool("dry-run", false, "show what would be removed, change nothing")
	purge := fs.Bool("purge", false, "also delete recorded events, keys and settings")
	var projects multiFlag
	fs.Var(&projects, "project", "also clean this project folder (repeatable; the current folder is always checked)")
	global := fs.Bool("global", false, "with a non-default data folder (AGENTV_HOME), also clean user-wide agent settings")
	keep := fs.Bool("keep-programs", false, "leave the program files in place")
	_ = fs.Parse(args)

	dir := dataDir()
	def, _ := defaultDataDir()
	isDefault := filepath.Clean(dir) == filepath.Clean(def)
	// User-wide agent settings (~/.claude/settings.json, ~/.claude.json,
	// Cursor, Windsurf, Claude Desktop) belong to the main install. A second
	// install in another data folder (tests, demos) must not strip them.
	userWide := isDefault || *global
	cfg, _ := config.Load(dir)
	if cfg == nil {
		cfg = &config.Config{}
	}
	problems := 0
	step := func(what string, err error) {
		switch {
		case err != nil:
			problems++
			fmt.Printf(" ✘ %s: %v\n", what, err)
		case *dry:
			fmt.Printf(" · would %s\n", what)
		default:
			fmt.Printf(" ✔ %s\n", what)
		}
	}
	fmt.Println("Removing AgentV Shield" + map[bool]string{true: " (dry run: nothing is changed)", false: ""}[*dry])

	if !userWide {
		fmt.Println(" · user-wide agent settings left alone (non-default data folder; add --global to include them)")
	}

	// 1. Claude Code hooks and gateway variables.
	settings := []string{}
	if p, err := claudecode.UserSettingsPath(); err == nil && userWide {
		settings = append(settings, p)
	}
	if wd, err := os.Getwd(); err == nil {
		projects = append(projects, wd)
	}
	for _, d := range projects {
		if abs, err := filepath.Abs(d); err == nil {
			settings = append(settings, claudecode.ProjectSettingsPath(abs), filepath.Join(abs, ".claude", "settings.json"))
		}
	}
	for _, p := range dedupe(settings) {
		s, err := claudecode.Check(p)
		if err != nil || len(s.InstalledFor) == 0 {
			if px, _ := claudecode.GatewayEnv(p); px == "" {
				continue
			}
		}
		var e error
		if !*dry {
			if e = claudecode.Uninstall(p); e == nil {
				_, e = removeGatewayEnvIfOurs(p, cfg)
			}
		}
		step("remove Claude Code hooks and gateway variables from "+p, e)
	}

	// 2. MCP servers wrapped by `agentv mcp install`.
	for _, p := range dedupe(mcpConfigCandidates(projects, userWide)) {
		ch, err := mcp.Unwrap(p, true)
		if err != nil {
			continue
		}
		n := 0
		for _, c := range ch {
			if c.Action == "unwrapped" {
				n++
			}
		}
		if n == 0 {
			continue
		}
		var e error
		if !*dry {
			_, e = mcp.Unwrap(p, false)
		}
		step(fmt.Sprintf("restore %d MCP server(s) in %s", n, p), e)
	}

	// 3. The gateway CA in the OS trust store.
	a, err := loadCA(dir)
	if err == nil && trustState(a) == "installed (current user)" {
		var e error
		if !*dry {
			e = uninstallTrust(a)
		}
		step("remove the AgentV Shield CA ("+a.Fingerprint()[:16]+") from your trust store", e)
	} else if err == nil && runtime.GOOS == "linux" {
		fmt.Println(" ! check your trust store for the AgentV Shield CA:")
		_ = uninstallTrust(a)
	}

	// 4. Team dashboard.
	if st, _ := team.Load(dir); st != nil {
		fmt.Printf(" ! connected to %s: run `agentv team leave` first if the dashboard should be told\n", st.URL)
	}

	// 5. Login start-up and the running daemon. Only for the default data
	// folder: a separate AGENTV_HOME (a test install) shares neither.
	if isDefault {
		var e error
		if !*dry {
			if d, err := binDir(); err == nil {
				if t := service.TrayPath(d); t != "" && trayRunning(t) {
					_ = exec.Command(t, "--quit").Run()
				}
			}
			e = errors.Join(service.Uninstall(), service.UninstallTray())
		}
		step("stop starting AgentV Shield at login and close the tray app", e)
	}
	if c, err := client.New(dir); err == nil && c.Send("GET", "/v1/status", nil, nil) == nil {
		var e error
		if !*dry {
			e = c.Send("POST", "/v1/shutdown", map[string]string{"reason": "uninstall"}, nil)
			if e == nil {
				e = waitStopped(c)
			}
		}
		step("stop the running agentvd", e)
	}

	// 6. Data.
	if *purge {
		var e error
		if !*dry {
			e = removeAll(dir)
			if isDefault {
				config.DeleteSecrets("admin-token", "allowlist-key", "db-key", daemon.CASealSecret, "team-device-secret")
			}
		}
		step("delete "+dir+map[bool]string{true: " and AgentV Shield's OS keystore entries", false: ""}[isDefault], e)
	} else {
		fmt.Println(" · kept your events and settings in", dir, "(add --purge to delete them)")
	}

	// 7. The program files, if our install script put them there.
	if in := currentInstall(); in != nil && isDefault && !*keep {
		var e error
		if !*dry {
			e = in.delete()
		}
		step("delete the program files", e)
		if problems > 0 {
			return fmt.Errorf("%d step(s) failed; the rest were done", problems)
		}
		return nil
	}
	exe, _ := os.Executable()
	fmt.Println()
	fmt.Println("Finally, remove the program files in", filepath.Dir(exe), "(or: brew uninstall agentv / winget uninstall AgentVShield.AgentVShield / npm rm -g agentv-shield / apt remove agentv).")
	if problems > 0 {
		return fmt.Errorf("%d step(s) failed; the rest were done", problems)
	}
	return nil
}

// waitStopped waits until agentvd stops answering.
func waitStopped(c *client.Client) error {
	for i := 0; i < 100; i++ {
		if c.Send("GET", "/v1/status", nil, nil) != nil {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("agentvd did not stop within 10 s")
}

// removeAll retries while the stopping daemon still holds its database.
func removeAll(dir string) error {
	var err error
	for i := 0; i < 50; i++ {
		if err = os.RemoveAll(dir); err == nil {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return err
}

func loadCA(dir string) (*ca.Authority, error) {
	if !ca.Exists(dir) {
		return nil, os.ErrNotExist
	}
	key, _, err := config.Secret(dir, daemon.CASealSecret)
	if err != nil {
		return nil, err
	}
	return ca.Load(dir, key)
}

func mcpConfigCandidates(projects []string, userWide bool) []string {
	out := []string{}
	if h, err := os.UserHomeDir(); err == nil && userWide {
		out = append(out, filepath.Join(h, ".claude.json"), filepath.Join(h, ".cursor", "mcp.json"), filepath.Join(h, ".codeium", "windsurf", "mcp_config.json"))
		switch runtime.GOOS {
		case "windows":
			out = append(out, filepath.Join(os.Getenv("APPDATA"), "Claude", "claude_desktop_config.json"))
		case "darwin":
			out = append(out, filepath.Join(h, "Library", "Application Support", "Claude", "claude_desktop_config.json"))
		default:
			out = append(out, filepath.Join(h, ".config", "Claude", "claude_desktop_config.json"))
		}
	}
	for _, d := range projects {
		out = append(out, filepath.Join(d, ".mcp.json"), filepath.Join(d, ".cursor", "mcp.json"), filepath.Join(d, ".vscode", "mcp.json"))
	}
	return out
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range in {
		k := filepath.Clean(s)
		if !seen[k] {
			seen[k] = true
			out = append(out, s)
		}
	}
	return out
}

func defaultDataDir() (string, error) {
	v, had := os.LookupEnv("AGENTV_HOME")
	os.Unsetenv("AGENTV_HOME")
	defer func() {
		if had {
			os.Setenv("AGENTV_HOME", v)
		}
	}()
	return config.DataDir()
}

type multiFlag []string

func (m *multiFlag) String() string     { return fmt.Sprint(*m) }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }
