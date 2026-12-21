package main

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"time"

	"github.com/agentv-dev/agentv-shield/adapters/ingest"
	"github.com/agentv-dev/agentv-shield/daemon/config"
	"github.com/agentv-dev/agentv-shield/event"
	"github.com/agentv-dev/agentv-shield/proxy/mcp"
)

func cmdMCP(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: agentv mcp wrap|http|install|uninstall")
	}
	switch args[0] {
	case "wrap":
		return cmdMCPWrap(args[1:])
	case "http":
		return cmdMCPHTTP(args[1:])
	case "install", "uninstall":
		fs := flag.NewFlagSet("mcp "+args[0], flag.ExitOnError)
		file := fs.String("config", "", "MCP config file (.mcp.json, .cursor/mcp.json, .vscode/mcp.json, ~/.claude.json, claude_desktop_config.json)")
		dry := fs.Bool("dry-run", false, "show what would change")
		_ = fs.Parse(args[1:])
		if *file == "" {
			return errors.New("--config is required")
		}
		var ch []mcp.Change
		var err error
		if args[0] == "install" {
			exe, _ := os.Executable()
			ch, err = mcp.Wrap(*file, exe, *dry)
		} else {
			ch, err = mcp.Unwrap(*file, *dry)
		}
		for _, c := range ch {
			fmt.Printf("  %-10s %s  %s\n", c.Action, c.Server, c.Note)
		}
		if err == nil && *dry {
			fmt.Println("(dry run: nothing written)")
		} else if err == nil {
			fmt.Println("Done. A backup was written next to the file if anything changed. Restart the agent so it relaunches its MCP servers.")
		}
		return err
	}
	return fmt.Errorf("unknown mcp command %q", args[0])
}

func mcpConfig(name string) (mcp.Config, *ingest.Client, error) {
	dir := dataDir()
	cfg, err := config.Load(dir)
	if err != nil {
		return mcp.Config{}, nil, err
	}
	cl, err := ingest.Open(dir)
	if err != nil {
		return mcp.Config{}, nil, err
	}
	cwd, _ := os.Getwd()
	agentName := os.Getenv(EnvAgent)
	if agentName == "" {
		agentName = "mcp-client"
	}
	session := os.Getenv(EnvSession)
	if session == "" {
		session = "mcp-" + name + "-" + event.NewID()
	}
	return mcp.Config{
		Server: name, Agent: event.Agent{Name: agentName, DetectedBy: "agentv-mcp-proxy"}, SessionID: session, CWD: cwd,
		HoldTimeout: time.Duration(cfg.PauseTimeoutSec+15) * time.Second,
	}, cl, nil
}

// cmdMCPWrap runs a stdio MCP server as a child and relays its traffic.
// Everything AgentV Shield prints goes to stderr: stdout belongs to MCP.
func cmdMCPWrap(args []string) error {
	fs := flag.NewFlagSet("mcp wrap", flag.ExitOnError)
	name := fs.String("name", "", "server name for events (default: command name)")
	_ = fs.Parse(args)
	rest := fs.Args()
	if len(rest) == 0 {
		return errors.New("usage: agentv mcp wrap --name NAME -- <server command> [args...]")
	}
	if *name == "" {
		*name = filepath.Base(rest[0])
	}
	cfg, cl, err := mcpConfig(*name)
	if err != nil {
		// Never break the agent's tool: run the server unproxied.
		fmt.Fprintln(os.Stderr, "agentv: MCP proxy disabled:", err)
		return execPassthrough(rest)
	}
	cmd := exec.Command(rest[0], rest[1:]...)
	cmd.Stderr = os.Stderr
	srvIn, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	srvOut, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	signal.Ignore(os.Interrupt)
	p := &mcp.Stdio{Cfg: cfg, Sender: cl}
	relayErr := p.Run(os.Stdin, os.Stdout, srvIn, srvOut)
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second): // spec: client closes stdin, waits, then terminates
		_ = cmd.Process.Kill()
		<-done
	}
	if relayErr != nil {
		fmt.Fprintln(os.Stderr, "agentv: MCP relay:", relayErr)
	}
	if cmd.ProcessState != nil && cmd.ProcessState.ExitCode() > 0 {
		os.Exit(cmd.ProcessState.ExitCode())
	}
	return nil
}

func execPassthrough(argv []string) error {
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			os.Exit(ee.ExitCode())
		}
		return err
	}
	return nil
}

// cmdMCPHTTP proxies a Streamable HTTP MCP server on a loopback port.
func cmdMCPHTTP(args []string) error {
	fs := flag.NewFlagSet("mcp http", flag.ExitOnError)
	name := fs.String("name", "", "server name for events")
	upstream := fs.String("upstream", "", "the MCP server's URL (e.g. https://mcp.example.com/mcp)")
	listen := fs.String("listen", "127.0.0.1:0", "loopback address to listen on")
	_ = fs.Parse(args)
	if *upstream == "" || *name == "" {
		return errors.New("usage: agentv mcp http --name NAME --upstream URL [--listen 127.0.0.1:PORT]")
	}
	u, err := url.Parse(*upstream)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return fmt.Errorf("bad --upstream %q", *upstream)
	}
	host, _, err := net.SplitHostPort(*listen)
	if err != nil || (host != "127.0.0.1" && host != "localhost" && host != "::1") {
		return errors.New("--listen must be a loopback address")
	}
	cfg, cl, err := mcpConfig(*name)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	p := &mcp.HTTP{Cfg: cfg, Sender: cl, Upstream: u, Client: &http.Client{Transport: &http.Transport{Proxy: http.ProxyFromEnvironment}}}
	fmt.Fprintf(os.Stderr, "agentv: proxying MCP server %q (%s)\n  point your agent at: http://%s%s\n", *name, u, ln.Addr(), u.Path)
	srv := &http.Server{Handler: p, ReadHeaderTimeout: 10 * time.Second}
	return srv.Serve(ln)
}
