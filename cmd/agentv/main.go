// Command agentv is the AgentV Shield CLI.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/agentv-dev/agentv-shield/adapters/claudecode"
	"github.com/agentv-dev/agentv-shield/daemon"
	"github.com/agentv-dev/agentv-shield/daemon/client"
	"github.com/agentv-dev/agentv-shield/daemon/config"
	"github.com/agentv-dev/agentv-shield/daemon/server"
	"github.com/agentv-dev/agentv-shield/daemon/service"
	"github.com/agentv-dev/agentv-shield/daemon/store"
	"github.com/agentv-dev/agentv-shield/event"
	"github.com/agentv-dev/agentv-shield/internal/release"
	"github.com/agentv-dev/agentv-shield/rules/engine"
	"github.com/agentv-dev/agentv-shield/rules/pack"
	"github.com/agentv-dev/agentv-shield/rules/ruletest"
	"github.com/agentv-dev/agentv-shield/team"
)

const usage = `agentv — see and control what AI coding agents do on this computer

Everyday:
  agentv open                 open the window (activity, sessions, rules, settings)
  agentv status               is it running, and what happened today
  agentv events               recent activity; add --severity warn for flags only
  agentv doctor               check the setup and say how to fix it

Connect an agent:
  agentv setup                find your agents and show how to connect each
  agentv setup claude-code    connect Claude Code
  agentv run -- <command>     run any other agent under supervision

Control:
  agentv rules list           show the rules
  agentv rules mode <id> enforce|watch
                              pause that action for your decision, or only warn

Manage:
  agentv start | stop         start or stop AgentV Shield now
  agentv update               install the newest signed release
  agentv uninstall            remove everything it changed

More commands (gateway, MCP, teams, CA): agentv help all
`

const usageAll = `agentv — antivirus for AI coding agents

Usage:
  agentv start                        start agentvd and the tray app now
  agentv stop                         stop both until the next login
  agentv open [VIEW]                  open the window: overview|activity|sessions|rules|settings
  agentv status [--json]              daemon state and today's activity
  agentv events [flags]               list recorded events (newest first)
      --severity log|warn|pause  --session ID  --agent NAME  --since 24h  --limit 50  --json
  agentv doctor                       diagnose setup problems
  agentv export FILE                  save everything recorded to a new file (JSON, one action per line)
  agentv update [--check] [--channel stable|beta] [--rollback]
  agentv uninstall [--dry-run] [--purge] [--project DIR] [--global]  remove hooks, MCP wrappers, the CA and login start-up
  agentv setup                        detect agents/IDEs and show how to connect each (changes nothing)
  agentv setup claude-code [--project DIR] [--gateway]
                                           install hooks (user settings by default); --gateway also routes
                                           Claude Code's API traffic through the local gateway
  agentv unsetup claude-code [--project DIR] [--gateway]
  agentv setup env [--agent NAME] [--shell powershell|sh]
                                           print proxy/CA variables for any CLI agent or raw API script
  agentv ca status|path|install|uninstall|rotate
                                           the gateway's local CA (install = add to your user trust store)
  agentv run [--agent NAME] [--no-gateway] -- <command> [args...]
                                           run any CLI agent under supervision: its process tree,
                                           commands and exit codes are recorded; network via the gateway
  agentv mcp install|uninstall --config FILE [--dry-run]
                                           route an agent's stdio MCP servers through AgentV Shield
  agentv mcp wrap --name NAME -- <server command>    (what install writes into the config)
  agentv mcp http --name NAME --upstream URL [--listen 127.0.0.1:PORT]
                                           proxy a remote (Streamable HTTP) MCP server on loopback
  agentv rules list|test [--dir DIR]  show rules / run rule fixtures, with your custom rules
                                           (custom rules: *.yaml in <data dir>/rules, loaded at start-up)
  agentv rules mode <id> watch|enforce
  agentv verify                       verify the event log hash chain
  agentv team join URL --token TOKEN  connect this device to a team dashboard (uploads metadata)
  agentv team status|leave
  agentv daemon                       run agentvd in the foreground
  agentv service install|uninstall    start agentvd at login (no admin rights)
  agentv ui-info                      admin endpoint + token for the tray app (JSON; same-user only)
  agentv ide-bridge                   read-only link for IDE extensions (JSON lines on stdin/stdout)
  agentv version
`

func main() {
	if len(os.Args) < 2 {
		fmt.Print(usage)
		os.Exit(2)
	}
	var err error
	args := os.Args[2:]
	switch os.Args[1] {
	case "status":
		err = cmdStatus(args)
	case "start":
		err = cmdStart()
	case "export":
		err = cmdExport(args)
	case "stop":
		err = cmdStop()
	case "open":
		err = cmdOpen(args)
	case "events":
		err = cmdEvents(args)
	case "doctor":
		err = cmdDoctor()
	case "update":
		err = cmdUpdate(args)
	case "uninstall":
		err = cmdUninstall(args)
	case "setup":
		switch {
		case len(args) == 0:
			err = cmdSetupDetect()
		case args[0] == "env":
			err = cmdSetupEnv(args[1:])
		default:
			err = cmdSetup(args, true)
		}
	case "ca":
		err = cmdCA(args)
	case "ui-info":
		err = cmdUIInfo()
	case "ide-bridge":
		err = cmdIDEBridge()
	case "unsetup":
		err = cmdSetup(args, false)
	case "rules":
		err = cmdRules(args)
	case "verify":
		err = cmdVerify()
	case "team":
		err = cmdTeam(args)
	case "daemon":
		err = daemon.Run(context.Background())
	case "hook":
		cmdHook(args) // never fails: must not break the agent
		return
	case "run":
		err = cmdRun(args)
	case "mcp":
		err = cmdMCP(args)
	case "service":
		err = cmdService(args)
	case "version", "--version":
		fmt.Println("agentv", daemon.Version)
	case "help", "-h", "--help":
		if len(args) > 0 && (args[0] == "all" || args[0] == "--all") {
			fmt.Print(usageAll)
		} else {
			fmt.Print(usage)
		}
	default:
		fmt.Fprintf(os.Stderr, "agentv: unknown command %q\n", os.Args[1])
		if c := closest(os.Args[1]); c != "" {
			fmt.Fprintf(os.Stderr, "Did you mean: agentv %s\n", c)
		}
		fmt.Fprintln(os.Stderr, "See: agentv help")
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func dataDir() string {
	d, err := config.DataDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	return d
}

func newClient() (*client.Client, error) { return client.New(dataDir()) }

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "JSON output")
	_ = fs.Parse(args)
	c, err := newClient()
	if err != nil {
		return err
	}
	var st server.Status
	if err := c.Get("/v1/status", nil, &st); err != nil {
		return err
	}
	if *asJSON {
		return printJSON(st)
	}
	fmt.Printf("AgentV Shield %s — %s (up %s)\n", st.Version, strings.ToUpper(st.State), st.Uptime)
	for _, p := range st.Problems {
		fmt.Println("  ! " + p)
	}
	fmt.Printf("  rules: %d (%d set to pause)\n", st.Rules, st.Enforcing)
	fmt.Printf("  today: %d actions, %d warnings, %d paused, %d sessions\n", st.Today.Total-st.Today.ByAgent["agentv"], st.Today.BySev["warn"], st.Today.BySev["pause"], st.Today.Sessions)
	if len(st.Today.ByAgent) > 0 {
		var parts []string
		for a, n := range st.Today.ByAgent {
			parts = append(parts, fmt.Sprintf("%s=%d", a, n))
		}
		sort.Strings(parts)
		fmt.Printf("  by agent: %s\n", strings.Join(parts, " "))
	}
	if !st.Today.LastEvent.IsZero() {
		fmt.Printf("  last event: %s ago\n", time.Since(st.Today.LastEvent).Round(time.Second))
	}
	fmt.Printf("  all-time events: %d   dropped: %d\n", st.Today.AllTime, st.Dropped)
	ks := "OS keystore"
	if !st.Keystore {
		ks = "FILE KEY (keystore unavailable)"
	}
	fmt.Printf("  hooks: http://%s   encryption key: %s\n", st.HookAddr, ks)
	if st.Today.LLMCalls > 0 {
		fmt.Printf("  LLM today: %d calls, %d tokens in, %d out, $%.4f\n", st.Today.LLMCalls, st.Today.TokensIn, st.Today.TokensOut, st.Today.CostUSD)
		var models []string
		for m := range st.Today.CostBy {
			models = append(models, m)
		}
		sort.Slice(models, func(i, j int) bool { return st.Today.CostBy[models[i]] > st.Today.CostBy[models[j]] })
		for _, m := range models {
			fmt.Printf("    %-28s $%.4f\n", m, st.Today.CostBy[m])
		}
	}
	fmt.Printf("  memory (Go runtime): heap %.1f MB, total from OS %.1f MB, %d goroutines\n", st.Memory.HeapInUseMB, st.Memory.GoSysMB, st.Memory.Goroutines)
	fmt.Printf("  UI clients: %d (tray app connected: %v)\n", st.UIClients, st.UIClients > 0)
	if g := st.Gateway; g != nil {
		fmt.Printf("  gateway: %s   inspected requests: %d   tunnels: %d   prices: %s\n", g.ProxyURL, g.Inspected, g.Tunnels, g.PriceVersion)
	} else {
		fmt.Println("  gateway: off")
	}
	return nil
}

func cmdEvents(args []string) error {
	fs := flag.NewFlagSet("events", flag.ExitOnError)
	sev := fs.String("severity", "", "minimum severity: warn | pause")
	session := fs.String("session", "", "session id")
	agent := fs.String("agent", "", "agent name")
	since := fs.String("since", "", "e.g. 1h, 24h")
	limit := fs.Int("limit", 30, "max events")
	asJSON := fs.Bool("json", false, "JSON output")
	_ = fs.Parse(args)
	c, err := newClient()
	if err != nil {
		return err
	}
	q := url.Values{}
	for k, v := range map[string]string{"severity": *sev, "session": *session, "agent": *agent, "since": *since} {
		if v != "" {
			q.Set(k, v)
		}
	}
	q.Set("limit", fmt.Sprint(*limit))
	var evs []event.Event
	if err := c.Get("/v1/events", q, &evs); err != nil {
		return err
	}
	if *asJSON {
		return printJSON(evs)
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "TIME\tSEV\tACTION\tTOOL\tTARGET\tRULES")
	for _, e := range evs {
		sevS := string(e.Severity)
		if e.Details["would_pause"] == true {
			sevS += "*"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", e.Timestamp.Format("15:04:05"), sevS, e.ActionType, e.Tool, oneLine(e.Target, 70), strings.Join(e.RuleIDs, ","))
	}
	tw.Flush()
	for _, e := range evs {
		for _, h := range e.Hits {
			fmt.Printf("  ⚑ %s  %s\n", h.ID, oneLine(h.Explain, 110))
		}
	}
	fmt.Println("(* = dangerous: would have paused if pausing were on for that rule)")
	return nil
}

// cmdExport writes the whole recorded history to a new file as JSON, one
// action per line.
func cmdExport(args []string) error {
	if len(args) != 1 || strings.HasPrefix(args[0], "-") {
		return errors.New("usage: agentv export FILE")
	}
	c, err := newClient()
	if err != nil {
		return err
	}
	f, err := os.OpenFile(args[0], os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	n, err := exportTo(f, func(after int64) (p server.Export, err error) {
		return p, c.Get("/v1/export", url.Values{"after": {fmt.Sprint(after)}}, &p)
	})
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(args[0]) // half a history must not look like all of it
		return err
	}
	fmt.Printf("Saved %d actions to %s. Secrets are redacted, but commands and file names are readable: share it with care.\n", n, args[0])
	return nil
}

func exportTo(w io.Writer, page func(after int64) (server.Export, error)) (int, error) {
	enc := json.NewEncoder(w)
	n := 0
	for after := int64(0); ; {
		p, err := page(after)
		if err != nil {
			return n, err
		}
		for _, e := range p.Events {
			if err := enc.Encode(e); err != nil {
				return n, err
			}
			n++
		}
		if p.Next <= after {
			return n, nil
		}
		after = p.Next
	}
}

func oneLine(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len([]rune(s)) > n {
		return string([]rune(s)[:n-1]) + "…"
	}
	return s
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func cmdSetup(args []string, install bool) error {
	if len(args) == 0 || args[0] != "claude-code" {
		return fmt.Errorf("usage: agentv %s claude-code [--project DIR]", map[bool]string{true: "setup", false: "unsetup"}[install])
	}
	fs := flag.NewFlagSet("setup", flag.ExitOnError)
	project := fs.String("project", "", "write .claude/settings.local.json in DIR instead of user settings")
	check := fs.Bool("check", false, "only report whether the hooks are installed (JSON)")
	gw := fs.Bool("gateway", false, "also route Claude Code's network traffic through the gateway (HTTPS_PROXY + NODE_EXTRA_CA_CERTS)")
	_ = fs.Parse(args[1:])
	var path string
	if *project != "" {
		abs, err := filepath.Abs(*project)
		if err != nil {
			return err
		}
		path = claudecode.ProjectSettingsPath(abs)
	} else {
		p, err := claudecode.UserSettingsPath()
		if err != nil {
			return err
		}
		path = p
	}
	if *check {
		st, err := claudecode.Check(path)
		if err != nil {
			return err
		}
		return printJSON(map[string]any{"connected": len(st.InstalledFor) > 0 && !st.DisableAllHook, "path": path})
	}
	cfg, err := config.LoadOrCreate(dataDir())
	if err != nil {
		return err
	}
	proxyURL, caPath := proxyURLFor(cfg, "claude-code"), ""
	if *gw {
		if cfg.GatewayAddr == "" {
			return fmt.Errorf("gateway disabled (gateway_addr empty in config.yaml)")
		}
		a, _, err := daemon.LoadCA(dataDir(), cfg)
		if err != nil {
			return err
		}
		caPath = a.CertPath
	}
	if !install {
		if *gw {
			if err := claudecode.UninstallGatewayEnv(path, proxyURL, caPath); err != nil {
				return err
			}
			fmt.Println("Removed AgentV Shield gateway variables from", path)
			return nil
		}
		if err := claudecode.Uninstall(path); err != nil {
			return err
		}
		fmt.Println("Removed AgentV Shield hooks from", path)
		// A full uninstall also drops gateway routing written by
		// `setup --gateway` (only values AgentV Shield wrote), so Claude Code
		// is never left pointing at a proxy that is no longer there.
		if removed, err := removeGatewayEnvIfOurs(path, cfg); err != nil {
			return err
		} else if removed {
			fmt.Println("Removed AgentV Shield gateway variables from", path)
		}
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe, err = filepath.Abs(exe); err != nil {
		return err
	}
	if err := claudecode.Install(path, "http://"+cfg.HookAddr, cfg.HookToken, cfg.HookTimeoutSec, exe, cfg.PauseTimeout()); err != nil {
		return err
	}
	fmt.Printf("Installed AgentV Shield hooks (%s) into %s\n", strings.Join(claudecode.HookEvents, ", "), path)
	if *gw {
		if err := claudecode.InstallGatewayEnv(path, proxyURL, caPath); err != nil {
			return err
		}
		fmt.Printf("Routed Claude Code's network traffic through the gateway: HTTPS_PROXY=%s, NODE_EXTRA_CA_CERTS=%s\n", proxyURL, caPath)
		fmt.Println("Only Claude Code trusts the AgentV Shield CA this way; nothing is added to the OS trust store.")
	}
	fmt.Println("Nothing is paused unless you turned that on for a rule. Claude Code's own permission prompts are unchanged.")
	fmt.Println("Start a new Claude Code session for the hooks to take effect.")
	return nil
}

func cmdRules(args []string) error {
	if len(args) == 0 {
		args = []string{"list"}
	}
	switch args[0] {
	case "list":
		if len(args) > 1 && args[1] == "--catalog" {
			// The default pack as JSON (no local modes): the team
			// dashboard's rule catalogue.
			b, err := ruleCatalog()
			if err != nil {
				return err
			}
			_, err = os.Stdout.Write(b)
			return err
		}
		cfg, _ := config.Load(dataDir())
		var modes map[string]string
		if cfg != nil {
			modes = cfg.RuleModes
		}
		// The organisation's signed policy overrides local modes, as in agentvd.
		st, _ := team.Load(dataDir())
		org, _ := team.LoadPolicy(dataDir(), st)
		eng, err := daemon.LoadEngine(dataDir(), team.MergeModes(modes, org))
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tSEVERITY\tMODE\tDESCRIPTION")
		for _, r := range eng.Rules() {
			mode := r.Mode
			if org != nil && org.Rules[r.ID] != "" {
				mode += " (org)"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", r.ID, r.Severity, mode, oneLine(r.Description, 80))
		}
		return tw.Flush()
	case "test":
		tf := flag.NewFlagSet("rules test", flag.ExitOnError)
		dir := tf.String("dir", daemon.UserRulesDir(dataDir()), "folder of custom rule files to test with the built-in pack")
		_ = tf.Parse(args[1:])
		fsys, n, err := engine.WithUserRules(pack.FS, *dir)
		if err != nil {
			return err
		}
		if n > 0 {
			fmt.Printf("including %d custom rule file(s) from %s\n", n, *dir)
		}
		res, err := ruletest.Run(fsys)
		if err != nil {
			return err
		}
		for _, f := range res.Failures {
			fmt.Println("FAIL", f)
		}
		fmt.Printf("%d rules, %d true-positive and %d false-positive fixtures, %d failures\n", res.Rules, res.TP, res.FP, len(res.Failures))
		if len(res.Failures) > 0 {
			return fmt.Errorf("rule fixtures failed")
		}
		return nil
	case "mode":
		if len(args) != 3 {
			return fmt.Errorf("usage: agentv rules mode <rule-id> watch|enforce")
		}
		c, err := newClient()
		if err != nil {
			return err
		}
		if err := c.Send("PUT", "/v1/rules/"+url.PathEscape(args[1])+"/mode", map[string]string{"mode": args[2]}, nil); err != nil {
			return err
		}
		fmt.Printf("%s is now in %s mode (saved to config.yaml).\n", args[1], strings.ToUpper(args[2]))
		if args[2] == "enforce" {
			fmt.Println("If it is a pause-severity rule, matching actions now wait for your decision in the tray app")
			fmt.Println("(or Claude Code's own prompt when the tray app is not running).")
		}
		return nil
	}
	return fmt.Errorf("usage: agentv rules list|test|mode")
}

func cmdVerify() error {
	c, err := newClient()
	if err != nil {
		return err
	}
	var res store.VerifyResult
	if err := c.Get("/v1/verify", nil, &res); err != nil {
		return err
	}
	if res.OK {
		fmt.Printf("Event log intact: %d rows, hash chain and seals verified.\n", res.Rows)
		return nil
	}
	return fmt.Errorf("event log TAMPERED at row %d: %s", res.BrokenAt, res.Reason)
}

// daemonPath returns the agentvd next to this program. The folder the
// program was called from comes first: Homebrew links it there, and the
// linked folder's own name changes with every version.
func daemonPath() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	name := "agentvd"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	p := filepath.Join(filepath.Dir(exe), name)
	if _, err := os.Stat(p); err == nil {
		return p, nil
	}
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		if q := filepath.Join(filepath.Dir(r), name); q != p {
			if _, err := os.Stat(q); err == nil {
				return q, nil
			}
		}
	}
	return "", fmt.Errorf("agentvd not found next to agentv (%s)", p)
}

func cmdService(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: agentv service install|uninstall")
	}
	switch args[0] {
	case "install":
		agentvd, err := daemonPath()
		if err != nil {
			return err
		}
		where, err := service.Install(agentvd)
		if err != nil {
			return err
		}
		fmt.Println("AgentV Shield will start at login:", where)
		if t := service.TrayPath(filepath.Dir(agentvd)); t != "" {
			if err := service.InstallTray(t); err != nil {
				return fmt.Errorf("the tray app could not be set up: %w", err)
			}
		}
		return nil
	case "uninstall":
		if err := errors.Join(service.Uninstall(), service.UninstallTray()); err != nil {
			return err
		}
		fmt.Println("agentvd login registration removed.")
		return nil
	}
	return fmt.Errorf("usage: agentv service install|uninstall")
}

// cmdHook relays a hook payload from stdin to agentvd and prints the
// response. Used for Claude Code events that do not accept http hooks
// (SessionStart). Always exits 0 so a daemon outage never blocks the agent.
func cmdHook(args []string) {
	if len(args) == 0 || args[0] != "claude-code" {
		return
	}
	cfg, err := config.Load(dataDir())
	if err != nil {
		return
	}
	body, err := io.ReadAll(io.LimitReader(os.Stdin, 8<<20))
	if err != nil {
		return
	}
	req, err := http.NewRequest("POST", "http://"+cfg.HookAddr+claudecode.HookPath, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+cfg.HookToken)
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == 200 {
		_, _ = io.Copy(os.Stdout, io.LimitReader(resp.Body, 1<<20))
	}
}

// ---- doctor ----

type check struct {
	name string
	ok   bool
	warn bool
	msg  string
}

func cmdDoctor() error {
	var checks []check
	add := func(name string, ok bool, warn bool, msg string) { checks = append(checks, check{name, ok, warn, msg}) }
	dir := dataDir()

	cfg, err := config.Load(dir)
	if err != nil {
		add("config", false, false, "not started yet — run `agentv start`")
		cfg = &config.Config{}
	} else {
		add("config", true, false, filepath.Join(dir, "config.yaml"))
	}

	_, ks, err := daemon.AdminToken(dir)
	switch {
	case err != nil:
		add("keystore", false, false, err.Error())
	case !ks:
		add("keystore", false, true, "OS keystore unavailable; keys are in 0600 files in the data dir")
	default:
		add("keystore", true, false, "keys held in the OS keystore")
	}

	// The same rule set agentvd loads: the pack plus valid custom rules.
	rulesFS, custom := fs.FS(pack.FS), 0
	if err := daemon.CheckUserRules(dir); err != nil {
		add("custom rules", false, false, "ignored by agentvd: "+err.Error())
	} else if f, n, err := engine.WithUserRules(pack.FS, daemon.UserRulesDir(dir)); err == nil && n > 0 {
		rulesFS, custom = f, n
	}
	res, err := ruletest.Run(rulesFS)
	if err != nil {
		add("rules", false, false, err.Error())
	} else {
		extra := ""
		if custom > 0 {
			extra = fmt.Sprintf(" (incl. %d custom file(s))", custom)
		}
		add("rules", len(res.Failures) == 0, false, fmt.Sprintf("%d rules compiled%s; %d fixtures, %d failures", res.Rules, extra, res.TP+res.FP, len(res.Failures)))
	}

	c, err := newClient()
	var st server.Status
	if err == nil {
		err = c.Get("/v1/status", nil, &st)
	}
	if err != nil {
		add("daemon", false, false, "not running — run `agentv start`")
	} else {
		add("daemon", true, false, fmt.Sprintf("%s, up %s, %d events today", st.State, st.Uptime, st.Today.Total))
		for _, p := range st.Problems {
			add("problem", false, true, p)
		}
	}

	if exe, e := os.Executable(); e == nil {
		if r, e := filepath.EvalSymlinks(exe); e == nil {
			exe = r
		}
		switch t := service.TrayPath(filepath.Dir(exe)); {
		case t == "":
			add("tray app", false, true, "not installed: no notifications or Pause window — run the installer again to add it")
		case !trayRunning(t):
			add("tray app", false, true, "not running: no notifications or Pause window — run `agentv start`")
		default:
			add("tray app", true, false, "running")
		}
	}

	if cfg.HookAddr != "" {
		hc := &http.Client{Timeout: 2 * time.Second}
		t0 := time.Now()
		resp, err := hc.Get("http://" + cfg.HookAddr + "/healthz")
		if err != nil {
			add("hook endpoint", false, false, err.Error())
		} else {
			resp.Body.Close()
			add("hook endpoint", resp.StatusCode == 200, false, fmt.Sprintf("http://%s responded in %s", cfg.HookAddr, time.Since(t0).Round(time.Microsecond)))
		}
	}

	if cfg.GatewayAddr != "" {
		if d, err := gatewayHealthy(cfg); err != nil {
			add("gateway", false, false, "http://"+cfg.GatewayAddr+": "+err.Error())
		} else {
			add("gateway", true, false, fmt.Sprintf("http://%s responded in %s", cfg.GatewayAddr, d.Round(time.Microsecond)))
		}
		if a, _, err := daemon.LoadCA(dir, cfg); err != nil {
			add("gateway CA", false, false, err.Error())
		} else {
			add("gateway CA", true, false, fmt.Sprintf("%s (expires %s, constrained to %d domains)", a.CertPath, a.Cert.NotAfter.Format("2006-01-02"), len(a.Permitted())))
		}
	}

	paths := []string{}
	if p, err := claudecode.UserSettingsPath(); err == nil {
		paths = append(paths, p)
	}
	if wd, err := os.Getwd(); err == nil {
		paths = append(paths, filepath.Join(wd, ".claude", "settings.json"), claudecode.ProjectSettingsPath(wd))
	}
	installed := false
	for _, p := range paths {
		s, err := claudecode.Check(p)
		if err != nil {
			add("claude-code settings", false, true, err.Error())
			continue
		}
		if s.DisableAllHook {
			add("claude-code settings", false, false, p+" sets disableAllHooks=true — AgentV Shield hooks will not run")
		}
		if px, _ := claudecode.GatewayEnv(p); px != "" {
			if u, err := url.Parse(px); err == nil && u.Host == cfg.GatewayAddr {
				add("claude-code gateway", true, false, p+" routes API traffic through the gateway")
			} else {
				add("claude-code gateway", false, true, p+" sets HTTPS_PROXY="+px+" (not the AgentV Shield gateway)")
			}
		}
		if len(s.InstalledFor) > 0 {
			installed = true
			want := "http://" + cfg.HookAddr + claudecode.HookPath
			if cfg.HookAddr != "" && s.URL != want {
				add("claude-code hooks", false, false, fmt.Sprintf("%s points to %s, daemon listens on %s — rerun setup", p, s.URL, want))
			} else {
				add("claude-code hooks", len(s.InstalledFor) >= len(claudecode.HookEvents), true, fmt.Sprintf("%s: %d/%d events hooked", p, len(s.InstalledFor), len(claudecode.HookEvents)))
			}
			if t := claudecode.PreToolUseTimeout(p); t > 0 && t < claudecode.PreToolTimeout(cfg.PauseTimeout()) {
				add("claude-code pause", false, true, fmt.Sprintf("%s: PreToolUse timeout %ds is shorter than the pause timeout (%ds) — a paused action would run when the hook times out; rerun setup", p, t, cfg.PauseTimeout()))
			}
		}
	}
	if !installed {
		add("claude-code hooks", false, true, "not installed — run `agentv setup claude-code`")
	}

	if cfg.WatchProcesses() {
		add("process watch", true, false, "following agents started outside AgentV Shield (commands sampled every 50 ms; file changes in sensitive folders)")
	} else {
		add("process watch", false, true, "off (process_watch: false) — only hooked and `agentv run` agents are seen")
	}
	switch {
	case release.PublicKey == "":
		add("updates", false, true, "development build "+daemon.Version+": update from source")
	case release.BaseURL == "" && os.Getenv("AGENTV_UPDATE_URL") == "":
		add("updates", true, false, daemon.Version+", signed releases (key "+keyID(mustPub())+"); no update channel set: update through the package manager or installer you used")
	default:
		add("updates", true, false, daemon.Version+" on the "+release.Channel+" channel — `agentv update --check`")
	}

	if c != nil && st.Version != "" {
		var vr store.VerifyResult
		if err := c.Get("/v1/verify", nil, &vr); err == nil {
			if vr.OK {
				add("event log integrity", true, false, fmt.Sprintf("%d rows verified", vr.Rows))
			} else {
				add("event log integrity", false, false, fmt.Sprintf("broken at row %d: %s", vr.BrokenAt, vr.Reason))
			}
		}
	}

	failed := 0
	for _, ch := range checks {
		mark := "✔"
		if !ch.ok && ch.warn {
			mark = "!"
		} else if !ch.ok {
			mark = "✘"
			failed++
		}
		fmt.Printf(" %s %-22s %s\n", mark, ch.name, ch.msg)
	}
	if failed > 0 {
		return fmt.Errorf("%d check(s) failed", failed)
	}
	return nil
}

// cmdUIInfo prints the admin endpoint and token for the tray app and IDE
// extension. The token is already readable by any process running as this
// user (OS keystore); printing it adds no new exposure.
func cmdUIInfo() error {
	dir := dataDir()
	tok, _, err := daemon.AdminToken(dir)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]string{"endpoint": server.AdminEndpoint(dir), "token": tok, "version": daemon.Version})
}
