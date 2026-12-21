package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/agentv-dev/agentv-shield/adapters/ingest"
	"github.com/agentv-dev/agentv-shield/daemon"
	"github.com/agentv-dev/agentv-shield/daemon/config"
	"github.com/agentv-dev/agentv-shield/daemon/server"
	"github.com/agentv-dev/agentv-shield/event"
	"github.com/agentv-dev/agentv-shield/internal/proctree"
)

// Environment variables `agentv run` sets for the supervised tree, so
// nested AgentV Shield components (the MCP proxy) join the same session.
const (
	EnvSession = "AGENTV_SESSION"
	EnvAgent   = "AGENTV_AGENT"
)

// knownAgents maps a launched executable to an agent name.
var knownAgents = map[string]string{
	"claude": "claude-code", "codex": "codex-cli", "aider": "aider", "gemini": "gemini-cli",
	"cursor-agent": "cursor-agent", "goose": "goose", "opencode": "opencode", "amp": "amp",
	"continue": "continue", "cline": "cline", "q": "amazon-q", "copilot": "copilot-cli",
}

// noisy processes that carry no information about what the agent did.
var noisy = map[string]bool{"conhost": true, "conhost.exe": true, "openconsole.exe": true}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	agentName := fs.String("agent", "", "agent name to record (default: derived from the command)")
	noGateway := fs.Bool("no-gateway", false, "do not route the command's network traffic through the gateway")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: agentv run [--agent NAME] [--no-gateway] -- <command> [args...]")
		fs.PrintDefaults()
	}
	_ = fs.Parse(args)
	rest := fs.Args()
	if len(rest) == 0 {
		fs.Usage()
		return errors.New("no command given")
	}
	name := *agentName
	if name == "" {
		base := strings.ToLower(strings.TrimSuffix(filepath.Base(rest[0]), filepath.Ext(rest[0])))
		if n, ok := knownAgents[base]; ok {
			name = n
		} else {
			name = base
		}
	}
	dir := dataDir()
	cfg, err := config.LoadOrCreate(dir)
	if err != nil {
		return err
	}
	cl, err := ingest.Open(dir)
	if err != nil {
		return err
	}
	session := "run-" + event.NewID()
	cwd, _ := os.Getwd()
	agent := event.Agent{Name: name, DetectedBy: "agentv-run"}

	env := os.Environ()
	env = append(env, EnvSession+"="+session, EnvAgent+"="+name)
	gatewayNote := "network: not routed through the gateway (--no-gateway)"
	if !*noGateway && cfg.GatewayAddr != "" {
		if _, err := gatewayHealthy(cfg); err == nil {
			if a, _, err := daemon.LoadCA(dir, cfg); err == nil {
				env = append(env, "HTTPS_PROXY="+proxyURLForSession(cfg, name, session), "HTTP_PROXY="+proxyURLForSession(cfg, name, session),
					"NO_PROXY=localhost,127.0.0.1,::1", "NODE_EXTRA_CA_CERTS="+a.CertPath, "NODE_USE_ENV_PROXY=1")
				if bundle, _ := pythonBundle(dir, a); bundle != "" {
					env = append(env, "REQUESTS_CA_BUNDLE="+bundle, "SSL_CERT_FILE="+bundle)
				}
				gatewayNote = "network: through the AgentV Shield gateway"
			}
		} else {
			gatewayNote = "network: gateway not reachable, traffic not inspected"
		}
	}

	cmd := exec.Command(rest[0], rest[1:]...)
	cmd.Env, cmd.Stdin, cmd.Stdout, cmd.Stderr = env, os.Stdin, os.Stdout, os.Stderr
	send := func(r server.IngestRequest) {
		r.Layer, r.Agent, r.SessionID, r.CWD = event.LayerProcess, agent, session, cwd
		cl.Send(r, 2*time.Second)
	}
	fmt.Fprintf(os.Stderr, "agentv: watching %s (session %s; %s)\n", name, session, gatewayNote)
	if err := cmd.Start(); err != nil {
		return err
	}
	root := uint32(cmd.Process.Pid)
	send(server.IngestRequest{Action: event.SessionStart, Tool: "agentv-run", Target: strings.Join(rest, " "), Phase: "meta",
		Details: map[string]any{"pid": root, "command": strings.Join(rest, " "), "gateway": !strings.Contains(gatewayNote, "not")}})
	// The launched command is itself an action (agentv run -- npm i x).
	rootLine := quoteArgs(rest)
	send(server.IngestRequest{Action: event.Exec, Tool: filepath.Base(rest[0]), Target: rootLine, Raw: rootLine, Shell: "bash", Phase: "pre",
		CorrelationKey: fmt.Sprintf("%s:%d", session, root), Details: map[string]any{"pid": root, "command": rootLine, "observed": "launched"}})

	// The terminal's Ctrl+C reaches the whole process group; we only keep
	// running so the session end is recorded.
	signal.Ignore(os.Interrupt)

	var wg sync.WaitGroup
	var mu sync.Mutex
	recent := map[string]time.Time{}
	tr := &proctree.Tracker{Root: root,
		OnStart: func(p proctree.Proc) {
			if noisy[strings.ToLower(p.Name)] {
				return
			}
			line := p.Cmdline
			if line == "" {
				line = p.Name
			}
			mu.Lock()
			dup := time.Since(recent[line]) < 2*time.Second
			recent[line] = time.Now()
			mu.Unlock()
			if dup {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				send(server.IngestRequest{Action: event.Exec, Tool: p.Name, Target: line, Raw: line, Shell: shellFor(p.Name), Phase: "pre",
					CorrelationKey: fmt.Sprintf("%s:%d", session, p.PID),
					Details:        map[string]any{"pid": p.PID, "ppid": p.PPID, "exe": p.Exe, "command": line, "observed": "sampled"}})
			}()
		},
		OnExit: func(e proctree.Exit) {
			// Successful exits are implied; failures are worth a row.
			if noisy[strings.ToLower(e.Name)] || !e.CodeKnow || e.Code == 0 {
				return
			}
			line := e.Cmdline
			if line == "" {
				line = e.Name
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				send(server.IngestRequest{Action: event.Exec, Tool: e.Name, Target: fmt.Sprintf("exited %d: %s", e.Code, line), Phase: "post",
					CorrelationKey: fmt.Sprintf("%s:%d", session, e.PID), Details: map[string]any{"pid": e.PID, "exit_code": e.Code}})
			}()
		}}
	ctx, cancel := context.WithCancel(context.Background())
	trDone := make(chan struct{})
	go func() { tr.Run(ctx); close(trDone) }()

	started := time.Now()
	werr := cmd.Wait()
	cancel()
	<-trDone
	wg.Wait()
	code := 0
	var ee *exec.ExitError
	if errors.As(werr, &ee) {
		code = ee.ExitCode()
	} else if werr != nil {
		code = 1
	}
	send(server.IngestRequest{Action: event.SessionEnd, Tool: "agentv-run", Target: fmt.Sprintf("exit %d", code), Phase: "meta",
		Details: map[string]any{"exit_code": code, "duration_s": time.Since(started).Seconds()}})
	if n := cl.Missed.Load(); n > 0 {
		fmt.Fprintf(os.Stderr, "agentv: %d events could not be delivered (is the daemon running? `agentv doctor`)\n", n)
	}
	os.Exit(code)
	return nil
}

func shellFor(name string) string {
	n := strings.ToLower(strings.TrimSuffix(name, ".exe"))
	if n == "powershell" || n == "pwsh" {
		return "powershell"
	}
	return "bash"
}

// quoteArgs renders argv as one POSIX-style command line for the parser.
func quoteArgs(argv []string) string {
	out := make([]string, len(argv))
	for i, a := range argv {
		if a == "" || strings.ContainsAny(a, " \t'\"$`\\|&;<>()*?") {
			a = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
		out[i] = a
	}
	return strings.Join(out, " ")
}
