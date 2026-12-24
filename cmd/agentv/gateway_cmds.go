package main

import (
	"errors"
	"flag"
	"fmt"
	"github.com/agentv-dev/agentv-shield/adapters/claudecode"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/agentv-dev/agentv-shield/daemon"
	"github.com/agentv-dev/agentv-shield/daemon/config"
	"github.com/agentv-dev/agentv-shield/proxy/ca"
)

// proxyURLFor returns the gateway URL with the agent name as the proxy
// username, which attributes the agent's traffic. A placeholder password
// is included because some clients (Python's urllib) send proxy
// credentials only when both parts are present; it is not a secret.
func proxyURLFor(cfg *config.Config, agent string) string {
	return proxyURLForSession(cfg, agent, "")
}

// proxyURLForSession also carries an `agentv run` session id in the
// password slot, so the gateway can link LLM calls to the run's session.
func proxyURLForSession(cfg *config.Config, agent, session string) string {
	u := url.URL{Scheme: "http", Host: cfg.GatewayAddr}
	if agent != "" {
		pass := "x"
		if session != "" {
			pass = session
		}
		u.User = url.UserPassword(agent, pass)
	}
	return u.String()
}

// ---------------------------------------------------------------- ca

func cmdCA(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: agentv ca status | path | install | uninstall | rotate")
	}
	dir := dataDir()
	cfg, err := config.LoadOrCreate(dir)
	if err != nil {
		return err
	}
	switch args[0] {
	case "path":
		fmt.Println(ca.CertPath(dir))
		return nil
	case "status":
		a, created, err := daemon.LoadCA(dir, cfg)
		if err != nil {
			return err
		}
		if created {
			fmt.Println("(created a new CA)")
		}
		fmt.Printf("CA certificate: %s\n", a.CertPath)
		fmt.Printf("  subject:   %s\n", a.Cert.Subject.CommonName)
		fmt.Printf("  sha256:    %s\n", a.Fingerprint())
		fmt.Printf("  expires:   %s\n", a.Cert.NotAfter.Format("2006-01-02"))
		fmt.Printf("  may only sign for (critical name constraints): %s\n", strings.Join(a.Permitted(), ", "))
		fmt.Printf("  OS trust store: %s\n", trustState(a))
		fmt.Println("Agents that read NODE_EXTRA_CA_CERTS / SSL_CERT_FILE trust it without an OS install (see `agentv setup`).")
		return nil
	case "install":
		a, _, err := daemon.LoadCA(dir, cfg)
		if err != nil {
			return err
		}
		return installTrust(a)
	case "uninstall":
		a, _, err := daemon.LoadCA(dir, cfg)
		if err != nil {
			return err
		}
		return uninstallTrust(a)
	case "rotate":
		key, _, err := config.Secret(dir, daemon.CASealSecret)
		if err != nil {
			return err
		}
		if old, err := ca.Load(dir, key); err == nil && trustState(old) == "installed (current user)" {
			_ = uninstallTrust(old)
		}
		a, err := ca.Create(dir, key, daemon.InspectList(cfg))
		if err != nil {
			return err
		}
		fmt.Printf("New CA %s (sha256 %s) for: %s\n", a.CertPath, a.Fingerprint()[:16], strings.Join(a.Permitted(), ", "))
		fmt.Println("Restart agentvd, and re-run `agentv ca install` if you had installed the old CA.")
		return nil
	}
	return fmt.Errorf("unknown ca command %q", args[0])
}

const loginKeychain = "Library/Keychains/login.keychain-db"

func keychain() string {
	h, _ := os.UserHomeDir()
	return filepath.Join(h, filepath.FromSlash(loginKeychain))
}

func trustState(a *ca.Authority) string {
	if runtime.GOOS == "darwin" {
		out, _ := exec.Command("security", "find-certificate", "-a", "-Z", "-c", a.Cert.Subject.CommonName, keychain()).Output()
		if strings.Contains(strings.ToLower(string(out)), strings.ToLower(a.Fingerprint())) {
			return "installed (current user)"
		}
		return "not installed"
	}
	if runtime.GOOS != "windows" {
		return "unknown on this OS (check your system trust settings)"
	}
	out, err := exec.Command("certutil", "-user", "-store", "Root", a.Cert.SerialNumber.Text(16)).CombinedOutput()
	if err == nil && strings.Contains(strings.ToLower(string(out)), strings.ToLower(a.Fingerprint()[:16])) {
		return "installed (current user)"
	}
	if err == nil && strings.Contains(string(out), a.Cert.Subject.CommonName) {
		return "installed (current user)"
	}
	return "not installed"
}

func installTrust(a *ca.Authority) error {
	fmt.Println("This adds the AgentV Shield CA to YOUR user's trusted root certificates, so apps that use the")
	fmt.Println("OS trust store (VS Code / Copilot, Cursor) accept the gateway's certificates.")
	fmt.Printf("The CA can only vouch for: %s (critical name constraints).\n", strings.Join(a.Permitted(), ", "))
	fmt.Println("Undo any time with `agentv ca uninstall`.")
	switch runtime.GOOS {
	case "windows":
		fmt.Println("Windows will now show a security warning; choose Yes to continue.")
		cmd := exec.Command("certutil", "-user", "-addstore", "Root", a.CertPath)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		return cmd.Run()
	case "darwin":
		fmt.Println("macOS will now ask for your password to confirm.")
		cmd := exec.Command("security", "add-trusted-cert", "-r", "trustRoot", "-k", keychain(), a.CertPath)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		return cmd.Run()
	default:
		fmt.Printf("Distribution-specific. For Debian/Ubuntu (system-wide, needs sudo):\n  sudo cp %q /usr/local/share/ca-certificates/agentv.crt && sudo update-ca-certificates\n", a.CertPath)
	}
	return nil
}

func uninstallTrust(a *ca.Authority) error {
	switch runtime.GOOS {
	case "windows":
		cmd := exec.Command("certutil", "-user", "-delstore", "Root", a.Cert.SerialNumber.Text(16))
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		return cmd.Run()
	case "darwin":
		cmd := exec.Command("security", "delete-certificate", "-t", "-Z", strings.ToUpper(a.Fingerprint()), keychain())
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		return cmd.Run()
	default:
		fmt.Println("Remove /usr/local/share/ca-certificates/agentv.crt and run `sudo update-ca-certificates --fresh`.")
	}
	return nil
}

// ---------------------------------------------------------------- setup (detect)

type found struct {
	name, where, how string
}

func lookPath(names ...string) string {
	for _, n := range names {
		if p, err := exec.LookPath(n); err == nil {
			return p
		}
	}
	return ""
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func globFirst(pattern string) string {
	m, _ := filepath.Glob(pattern)
	sort.Strings(m)
	if len(m) > 0 {
		return m[len(m)-1]
	}
	return ""
}

func versionOf(bin string, args ...string) string {
	if bin == "" {
		return ""
	}
	out, err := exec.Command(bin, args...).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0])
}

// nodeEnvProxyOK: Node honours HTTPS_PROXY natively only with
// NODE_USE_ENV_PROXY=1 on >= 22.21 (22.x) or >= 24.0.
func nodeEnvProxyOK(v string) bool {
	v = strings.TrimPrefix(v, "v")
	parts := strings.Split(v, ".")
	if len(parts) < 2 {
		return false
	}
	maj, _ := strconv.Atoi(parts[0])
	min, _ := strconv.Atoi(parts[1])
	return maj >= 24 || (maj == 22 && min >= 21) || maj == 23
}

func detectAgents() []found {
	home, _ := os.UserHomeDir()
	local := os.Getenv("LOCALAPPDATA")
	roaming := os.Getenv("APPDATA")
	var out []found
	app := func(names ...string) string {
		var at []string
		for _, n := range names {
			switch runtime.GOOS {
			case "windows":
				at = append(at, filepath.Join(local, "Programs", n))
			case "darwin":
				at = append(at, filepath.Join("/Applications", n+".app"), filepath.Join(home, "Applications", n+".app"))
			}
		}
		for _, p := range at {
			if exists(p) {
				return p
			}
		}
		return ""
	}
	add := func(name, where, how string) { out = append(out, found{name, where, how}) }

	if p := lookPath("claude"); p != "" {
		add("Claude Code (CLI)", p, "hooks + gateway: `agentv setup claude-code --gateway`")
	} else if p := firstNonEmpty(globFirst(filepath.Join(roaming, "Claude", "claude-code", "*", "*", "claude.exe")),
		globFirst(filepath.Join(home, "Library", "Application Support", "Claude", "claude-code", "*", "claude.app"))); p != "" {
		add("Claude Code (bundled with the Claude desktop app)", p, "hooks + gateway: `agentv setup claude-code --gateway`")
	} else if exists(filepath.Join(home, ".claude")) {
		add("Claude Code (settings only)", filepath.Join(home, ".claude"), "hooks + gateway: `agentv setup claude-code --gateway`")
	}
	vscode := firstNonEmpty(lookPath("code"), app("Microsoft VS Code", "Visual Studio Code"))
	if vscode != "" {
		add("VS Code", vscode, "gateway via VS Code `http.proxy` + `agentv ca install` (OS trust store)")
		exts := filepath.Join(home, ".vscode", "extensions")
		for prefix, name := range map[string]string{"github.copilot": "GitHub Copilot", "anthropic.claude-code": "Claude Code for VS Code",
			"saoudrizwan.claude-dev": "Cline", "continue.continue": "Continue", "rooveterinaryinc.roo-cline": "Roo Code"} {
			if p := globFirst(filepath.Join(exts, prefix+"-*")); p != "" {
				add("  "+name+" extension", p, "covered by the VS Code gateway setup (extension proxy support must be verified per extension)")
			}
		}
	}
	if p := firstNonEmpty(lookPath("cursor"), app("Cursor")); p != "" {
		add("Cursor", p, "gateway via `http.proxy` + `agentv ca install`; Cursor's own backend (gRPC) is metadata-only")
	}
	if p := firstNonEmpty(lookPath("windsurf"), app("Windsurf")); p != "" {
		add("Windsurf", p, "gateway via `http.proxy` + `agentv ca install`")
	}
	if p := lookPath("codex"); p != "" {
		add("Codex CLI", p, "gateway: run it with the variables from `agentv setup env --agent codex`")
	}
	if p := lookPath("gemini"); p != "" {
		add("Gemini CLI", p, "gateway: `agentv setup env --agent gemini`")
	}
	if p := lookPath("aider"); p != "" {
		add("Aider", p, "gateway: `agentv setup env --agent aider` (Python: uses the CA bundle)")
	}
	if p := lookPath("node"); p != "" {
		v := versionOf(p, "--version")
		note := "raw scripts: NODE_USE_ENV_PROXY=1 is honoured"
		if !nodeEnvProxyOK(v) {
			note = "raw scripts: this Node ignores HTTPS_PROXY (needs >= 22.21 / 24); SDKs need an explicit proxy agent"
		}
		add("Node.js "+v, p, note)
	}
	if p := lookPath("python", "python3"); p != "" {
		add("Python "+strings.TrimPrefix(versionOf(p, "--version"), "Python "), p, "raw scripts: HTTPS_PROXY + REQUESTS_CA_BUNDLE/SSL_CERT_FILE from `agentv setup env`")
	}
	return out
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

func cmdSetupDetect() error {
	cfg, err := config.LoadOrCreate(dataDir())
	if err != nil {
		return err
	}
	fmt.Println("AgentV Shield setup — detected on this machine:")
	fs := detectAgents()
	if len(fs) == 0 {
		fmt.Println("  (no known agents or IDEs found)")
	}
	for _, f := range fs {
		fmt.Printf("  • %-46s %s\n      → %s\n", f.name, f.where, f.how)
	}
	fmt.Println()
	if cfg.GatewayAddr == "" {
		fmt.Println("Gateway: disabled in config.yaml (gateway_addr is empty).")
	} else {
		fmt.Printf("Gateway: %s   CA: %s\n", proxyURLFor(cfg, ""), ca.CertPath(dataDir()))
	}
	fmt.Println("Nothing has been changed. Each command above changes only what it names; all are reversible.")
	return nil
}

// ---------------------------------------------------------------- setup env

func cmdSetupEnv(args []string) error {
	fs := flag.NewFlagSet("setup env", flag.ExitOnError)
	agent := fs.String("agent", "script", "agent name recorded for this traffic")
	shell := fs.String("shell", map[bool]string{true: "powershell", false: "sh"}[runtime.GOOS == "windows"], "powershell | sh")
	_ = fs.Parse(args)
	dir := dataDir()
	cfg, err := config.LoadOrCreate(dir)
	if err != nil {
		return err
	}
	if cfg.GatewayAddr == "" {
		return errors.New("gateway disabled (gateway_addr empty in config.yaml)")
	}
	a, _, err := daemon.LoadCA(dir, cfg)
	if err != nil {
		return err
	}
	vars := [][2]string{
		{"HTTPS_PROXY", proxyURLFor(cfg, *agent)},
		{"NO_PROXY", "localhost,127.0.0.1,::1"},
		{"NODE_EXTRA_CA_CERTS", a.CertPath},
		{"NODE_USE_ENV_PROXY", "1"},
	}
	if bundle, note := pythonBundle(dir, a); bundle != "" {
		vars = append(vars, [2]string{"REQUESTS_CA_BUNDLE", bundle}, [2]string{"SSL_CERT_FILE", bundle})
	} else if note != "" {
		fmt.Fprintln(os.Stderr, "note:", note)
	}
	for _, v := range vars {
		if *shell == "powershell" {
			fmt.Printf("$env:%s = '%s'\n", v[0], v[1])
		} else {
			fmt.Printf("export %s='%s'\n", v[0], v[1])
		}
	}
	return nil
}

// pythonBundle writes a CA bundle = certifi's bundle + the AgentV Shield CA,
// because SSL_CERT_FILE / REQUESTS_CA_BUNDLE replace (not extend) the
// default roots.
func pythonBundle(dir string, a *ca.Authority) (string, string) {
	py := lookPath("python", "python3")
	if py == "" {
		return "", ""
	}
	out, err := exec.Command(py, "-I", "-c", "import certifi; print(certifi.where())").Output()
	if err != nil {
		return "", "Python found but certifi is not installed; Python HTTPS through the gateway needs a CA bundle"
	}
	src := strings.TrimSpace(string(out))
	roots, err := os.ReadFile(src)
	if err != nil {
		return "", err.Error()
	}
	bundle := filepath.Join(ca.Dir(dir), "python-bundle.pem")
	b := append(append(append([]byte{}, roots...), '\n'), a.CertPEM...)
	if err := os.WriteFile(bundle, b, 0o644); err != nil {
		return "", err.Error()
	}
	return bundle, ""
}

// gatewayHealthy checks the gateway's /healthz.
func gatewayHealthy(cfg *config.Config) (time.Duration, error) {
	hc := &http.Client{Timeout: 2 * time.Second}
	t0 := time.Now()
	resp, err := hc.Get("http://" + cfg.GatewayAddr + "/healthz")
	if err != nil {
		return 0, err
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		return 0, fmt.Errorf("status %d", resp.StatusCode)
	}
	return time.Since(t0), nil
}

// removeGatewayEnvIfOurs removes the gateway variables from a Claude Code
// settings file if they still hold AgentV Shield's values, and reports
// whether anything was removed.
func removeGatewayEnvIfOurs(path string, cfg *config.Config) (bool, error) {
	before, beforeCA := claudecode.GatewayEnv(path)
	if before == "" && beforeCA == "" {
		return false, nil
	}
	if err := claudecode.UninstallGatewayEnv(path, proxyURLFor(cfg, "claude-code"), ca.CertPath(dataDir())); err != nil {
		return false, err
	}
	after, afterCA := claudecode.GatewayEnv(path)
	return after != before || afterCA != beforeCA, nil
}
