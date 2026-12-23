// Package daemon wires agentvd together: config, keystore, store, rules,
// pipeline and the two servers.
package daemon

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sync"
	"syscall"
	"time"

	"github.com/agentv-dev/agentv-shield/daemon/broker"
	"github.com/agentv-dev/agentv-shield/daemon/config"
	"github.com/agentv-dev/agentv-shield/daemon/pipeline"
	"github.com/agentv-dev/agentv-shield/daemon/server"
	"github.com/agentv-dev/agentv-shield/daemon/store"
	"github.com/agentv-dev/agentv-shield/event"
	"github.com/agentv-dev/agentv-shield/internal/logfile"
	"github.com/agentv-dev/agentv-shield/proxy/ca"
	"github.com/agentv-dev/agentv-shield/proxy/gateway"
	"github.com/agentv-dev/agentv-shield/proxy/llm"
	"github.com/agentv-dev/agentv-shield/rules/engine"
	"github.com/agentv-dev/agentv-shield/rules/pack"
	"github.com/agentv-dev/agentv-shield/supply"
	"github.com/agentv-dev/agentv-shield/team"
)

// MemoryLimit is the daemon's soft Go heap limit.
const MemoryLimit = 24 << 20

// Version is set at build time with -ldflags "-X .../daemon.Version=...".
var Version = "0.1.0-dev"

// EngineEnv returns the rule environment for this machine.
func EngineEnv(dataDir string) engine.Env {
	home, _ := os.UserHomeDir()
	env := engine.Env{Home: home, Tmp: os.TempDir(), OS: runtime.GOOS, ShieldDir: dataDir}
	if cfg, err := config.Load(dataDir); err == nil {
		env.ProdPatterns = cfg.ProdPatterns
	}
	return env
}

// UserRulesDir holds custom rule files (*.yaml), loaded at start-up.
func UserRulesDir(dataDir string) string { return filepath.Join(dataDir, "rules") }

// LoadEngine compiles the default pack plus custom rules, with mode
// overrides. If the custom rules do not compile they are left out (with a
// warning in the log; `agentv rules test` and doctor show why), so a
// bad file never stops agentvd.
func LoadEngine(dataDir string, modes map[string]string) (*engine.Engine, error) {
	if err := CheckUserRules(dataDir); err == nil {
		if fsys, n, err := engine.WithUserRules(pack.FS, UserRulesDir(dataDir)); err == nil && n > 0 {
			return engine.Load(fsys, EngineEnv(dataDir), modes)
		}
	} else {
		slog.Warn("custom rules ignored", "dir", UserRulesDir(dataDir), "err", err)
	}
	return engine.Load(pack.FS, EngineEnv(dataDir), modes)
}

// CheckUserRules compiles the custom rules with the pack and reports why
// they cannot be used.
func CheckUserRules(dataDir string) error {
	fsys, n, err := engine.WithUserRules(pack.FS, UserRulesDir(dataDir))
	if err != nil || n == 0 {
		return err
	}
	_, err = engine.Load(fsys, EngineEnv(dataDir), nil)
	return err
}

// AdminToken returns the admin API token (from the OS keystore).
func AdminToken(dataDir string) (string, bool, error) {
	b, ks, err := config.Secret(dataDir, "admin-token")
	return hex.EncodeToString(b), ks, err
}

// Run starts agentvd in the foreground until ctx is cancelled or a signal arrives.
func Run(ctx context.Context) error {
	// Memory budget (target < 50 MB): a soft heap limit makes the GC work
	// harder near the cap instead of letting the heap double. GOMEMLIMIT
	// in the environment still wins.
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(MemoryLimit)
	}
	dir, err := config.DataDir()
	if err != nil {
		return err
	}
	// Logs go to stderr and to a rotated file (5 MB × 4), so a daemon
	// started at login without a console is still diagnosable.
	var logOut io.Writer = os.Stderr
	if lf, err := logfile.Open(filepath.Join(dir, "logs", "agentvd.log"), 5<<20, 3); err == nil {
		defer lf.Close()
		logOut = io.MultiWriter(os.Stderr, lf)
	}
	slog.SetDefault(slog.New(slog.NewJSONHandler(logOut, &slog.HandlerOptions{Level: slog.LevelInfo})))
	// problems are shown in the window and by `agentv doctor`.
	var problems []string
	cfg, note, err := config.LoadOrRecover(dir)
	if err != nil {
		return err
	}
	if note != "" {
		slog.Error(note)
		problems = append(problems, note)
	}
	if err := CheckUserRules(dir); err != nil {
		problems = append(problems, "Your custom rules are not used: "+err.Error())
	}
	dbKey, ks1, err := config.Secret(dir, "db-key")
	if err != nil {
		return fmt.Errorf("db key: %w", err)
	}
	adminTok, ks2, err := AdminToken(dir)
	if err != nil {
		return fmt.Errorf("admin token: %w", err)
	}
	teamSt, err := team.Load(dir)
	if err != nil {
		slog.Warn("team enrolment unreadable", "err", err)
	}
	orgPol, err := team.LoadPolicy(dir, teamSt)
	if err != nil {
		// A policy that no longer verifies is not applied (tamper).
		slog.Warn("organisation policy ignored", "err", err)
		orgPol = nil
	}
	eng, err := LoadEngine(dir, team.MergeModes(cfg.RuleModes, orgPol))
	if err != nil {
		return fmt.Errorf("rules: %w", err)
	}

	// Bind the hook port first: it doubles as a single-instance lock.
	hookLn, err := net.Listen("tcp", cfg.HookAddr)
	if err != nil {
		return fmt.Errorf("hook listener %s (is agentvd already running?): %w", cfg.HookAddr, err)
	}
	if host, _, _ := net.SplitHostPort(hookLn.Addr().String()); host != "127.0.0.1" && host != "::1" {
		hookLn.Close()
		return errors.New("refusing to listen for hooks on a non-loopback address")
	}
	adminEP := server.AdminEndpoint(dir)
	adminLn, err := server.ListenAdmin(adminEP)
	if err != nil {
		hookLn.Close()
		return fmt.Errorf("admin listener: %w", err)
	}

	st, note, err := store.OpenOrRecover(filepath.Join(dir, "events.db"), dbKey)
	if err != nil {
		return err
	}
	if note != "" {
		slog.Error(note)
		problems = append(problems, note)
	}
	defer st.Close()

	username := "unknown"
	if u, err := user.Current(); err == nil {
		username = u.Username
	}
	// Broker: live stream for UI clients and Pause decisions. Events go to
	// the store and the broker.
	allowKey, _, err := config.Secret(dir, "allowlist-key")
	if err != nil {
		return fmt.Errorf("allowlist key: %w", err)
	}
	allow, err := broker.LoadAllowList(filepath.Join(dir, "allowlist.json"), allowKey)
	if err != nil {
		return fmt.Errorf("allowlist: %w", err)
	}
	br := broker.New(time.Duration(cfg.PauseTimeout())*time.Second, cfg.PauseTimeoutAction != "allow", allow)
	pl := pipeline.New(eng, EngineEnv(dir), teeSink{st, br}, pipeline.LogNotifier{}, cfg.DeviceID, username)
	pl.SetDecider(br)
	pl.SetExceptions(allow)
	sup := supply.New(supply.Public, supply.CachePath(dir), cfg.SupplyLookups())
	pl.SetSupply(sup)
	if home, err := os.UserHomeDir(); err == nil {
		pl.SetKubeContext(pipeline.KubeContextReader(home))
	}
	br.Describe = func(id string) string {
		for _, r := range pl.Engine().Rules() {
			if r.ID == id {
				return r.Description
			}
		}
		return ""
	}
	pl.Warm()
	started := time.Now()
	pl.Process(pipeline.Capture{Layer: event.LayerDaemon, Agent: event.Agent{Name: "agentv", DetectedBy: "self"}, Action: event.ToolOther, Tool: "agentvd", Target: "AgentV Shield started, version " + Version, Phase: "meta",
		Details: map[string]any{"version": Version, "keystore": ks1 && ks2, "pid": os.Getpid()}})

	// Gateway (HTTP(S) proxy). Its CA key is sealed under a keystore secret.
	var gwSrv *http.Server
	var gwStatus func() *server.GatewayStatus
	var obs *NetObserver
	if cfg.GatewayAddr != "" {
		gw, gwLn, o, err := startGateway(dir, cfg, pl, st)
		obs = o
		if err != nil {
			slog.Error("gateway disabled", "err", err)
			problems = append(problems, "The network gateway did not start, so agents set up to use it cannot connect: "+err.Error())
		} else {
			gwSrv = &http.Server{Handler: gw, ReadHeaderTimeout: 30 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 1 << 20}
			go func() {
				if err := gwSrv.Serve(gwLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
					slog.Error("gateway stopped", "err", err)
				}
			}()
			gwStatus = func() *server.GatewayStatus {
				a, i, t := gw.Stats()
				return &server.GatewayStatus{Addr: cfg.GatewayAddr, ProxyURL: "http://" + cfg.GatewayAddr, CACert: gw.CA.CertPath,
					CAFingerprint: gw.CA.Fingerprint(), CAPermitted: gw.CA.Permitted(), Active: a, Inspected: i, Tunnels: t, PriceVersion: llm.PriceVersion()}
			}
			slog.Info("gateway listening", "addr", cfg.GatewayAddr, "ca", gw.CA.CertPath)
		}
	}

	hook := &server.HookHandler{Pipeline: pl, Token: cfg.HookToken, Started: started}
	admin := &server.AdminHandler{Store: st, Token: adminTok, Started: started, Version: Version, Rules: func() []engine.Rule { return pl.Engine().Rules() },
		HookAddr: cfg.HookAddr, Keystore: ks1 && ks2, DataDir: dir}
	admin.HookStats = hook.Stats
	admin.Problems = func() []string {
		p := append([]string(nil), problems...)
		if n := st.Failed(); n > 0 {
			p = append(p, fmt.Sprintf("%d events could not be saved. Is the disk full? Agents are still being checked.", n))
		}
		if n := st.Dropped(); n > 0 {
			p = append(p, fmt.Sprintf("%d events were not recorded because the disk was too slow. Agents were still checked.", n))
		}
		return p
	}
	admin.Gateway = gwStatus
	admin.Broker = br
	ctl := &control{dir: dir, cfg: cfg, pl: pl, broker: br, obs: obs, sup: sup, org: orgPol}
	admin.Control = ctl
	admin.Managed = ctl.Managed
	if obs != nil {
		obs.SetTrusted(ctl.trusted())
	}
	hostname, _ := os.Hostname()
	home, _ := os.UserHomeDir()
	syncer := &team.Syncer{Dir: dir, Store: st, Home: home, Interval: 30 * time.Second, Apply: ctl.ApplyOrgPolicy, Managed: orgPol != nil,
		Info: team.DeviceInfo{Hostname: hostname, OS: runtime.GOOS, Arch: runtime.GOARCH, User: username, Version: Version}}
	admin.TeamKick = syncer.Kick
	shutdownReq := make(chan struct{})
	var shutdownOnce sync.Once
	admin.Shutdown = func(reason string) {
		shutdownOnce.Do(func() {
			pl.Process(pipeline.Capture{Layer: event.LayerDaemon, Agent: event.Agent{Name: "agentv", DetectedBy: "self"}, Action: event.ToolOther, Tool: "agentvd",
				Target: "agentvd stopped: " + reason, Phase: "meta", Details: map[string]any{"reason": reason}})
			close(shutdownReq)
		})
	}
	go syncer.Run(ctx)
	if allow.Rejected != 0 {
		pl.Process(pipeline.Capture{Layer: event.LayerDaemon, Agent: event.Agent{Name: "agentv", DetectedBy: "self"}, Action: event.ToolOther, Tool: "agentvd",
			Target: "allowlist entries with invalid signatures were ignored", Phase: "meta", Details: map[string]any{"rejected": allow.Rejected, "tamper": true}})
	}
	hookSrv := &http.Server{Handler: hook.Routes(), ConnState: hook.ConnState, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 610 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
	admin.CheckDecider = trayOnlyDecider()
	admin.CheckChanger = noAgentChanger(admin.CheckDecider)
	admin.OnChange = func(ch server.Change) { recordChange(pl, ch) }
	adminSrv := &http.Server{Handler: admin.Routes(), ReadHeaderTimeout: 5 * time.Second, ConnContext: server.ConnContext}

	go retentionLoop(ctx, st, pl, ctl.retention)
	if cfg.WatchProcesses() {
		startProcessWatch(ctx, pl, dir)
	}

	errc := make(chan error, 2)
	go func() { errc <- hookSrv.Serve(hookLn) }()
	go func() { errc <- adminSrv.Serve(adminLn) }()
	slog.Info("agentvd started", "version", Version, "hook", "http://"+cfg.HookAddr, "admin", adminEP, "rules", len(eng.Rules()), "keystore", ks1 && ks2)

	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	select {
	case <-ctx.Done():
	case <-shutdownReq:
		slog.Info("agentvd stopping on request (update)")
	case err := <-errc:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("server failed", "err", err)
		}
	}
	// Hand any paused actions back to the agent's own prompt before the
	// hook server stops, so no agent is left holding a dead connection.
	br.Close()
	shut, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = hookSrv.Shutdown(shut)
	if gwSrv != nil {
		_ = gwSrv.Close()
	}
	_ = adminSrv.Shutdown(shut)
	pl.Process(pipeline.Capture{Layer: event.LayerDaemon, Agent: event.Agent{Name: "agentv", DetectedBy: "self"}, Action: event.ToolOther, Tool: "agentvd", Target: "AgentV Shield stopped", Phase: "meta"})
	st.Flush()
	slog.Info("agentvd stopped")
	return nil
}

// retentionLoop prunes events older than the retention period shortly
// after start and then daily.
func retentionLoop(ctx context.Context, st *store.Store, pl *pipeline.Pipeline, retention func() int) {
	t := time.NewTimer(2 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		days := retention()
		cut := time.Now().AddDate(0, 0, -days)
		if err := st.RemoveDamaged(cut); err != nil {
			slog.Warn("retention: damaged history not removed", "err", err)
		}
		n, err := st.Prune(cut)
		switch {
		case err != nil:
			slog.Error("retention: prune failed", "err", err)
		case n > 0:
			slog.Info("retention: pruned old events", "rows", n, "days", days)
			pl.Process(pipeline.Capture{Layer: event.LayerDaemon, Agent: event.Agent{Name: "agentv", DetectedBy: "self"}, Action: event.ToolOther, Tool: "agentvd",
				Target: fmt.Sprintf("removed %d events older than %d days", n, days), Phase: "meta", Details: map[string]any{"retention_days": days, "pruned": n}})
		}
		t.Reset(24 * time.Hour)
	}
}

// CASealSecret names the keystore secret that seals the CA private key.
const CASealSecret = "ca-seal-key"

// InspectList is the set of DNS subtrees the CA is created for.
func InspectList(cfg *config.Config) []string {
	return append(append([]string(nil), ca.DefaultPermitted...), cfg.GatewayInspect...)
}

// LoadCA loads the gateway CA, creating it on first use.
func LoadCA(dir string, cfg *config.Config) (*ca.Authority, bool, error) {
	key, _, err := config.Secret(dir, CASealSecret)
	if err != nil {
		return nil, false, fmt.Errorf("ca seal key: %w", err)
	}
	return ca.LoadOrCreate(dir, key, InspectList(cfg))
}

func startGateway(dir string, cfg *config.Config, pl *pipeline.Pipeline, st *store.Store) (*gateway.Gateway, net.Listener, *NetObserver, error) {
	authority, created, err := LoadCA(dir, cfg)
	if err != nil {
		return nil, nil, nil, err
	}
	if created {
		slog.Info("created gateway CA (not trusted anywhere until you opt in)", "cert", authority.CertPath)
	}
	ln, err := net.Listen("tcp", cfg.GatewayAddr)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("gateway listener %s: %w", cfg.GatewayAddr, err)
	}
	if host, _, _ := net.SplitHostPort(ln.Addr().String()); host != "127.0.0.1" && host != "::1" {
		ln.Close()
		return nil, nil, nil, errors.New("refusing to run the gateway on a non-loopback address")
	}
	obs := NewNetObserver(pl, st)
	obs.SetTrusted(cfg.TrustedDomains)
	obs.SetBypass(cfg.GatewayBypass)
	gw := gateway.New(authority, obs.OnRecord)
	gw.Inspect = obs.Inspect
	return gw, ln, obs, nil
}

// teeSink stores every event and publishes it to UI clients.
type teeSink struct {
	st *store.Store
	br *broker.Broker
}

func (t teeSink) Enqueue(e *event.Event) bool {
	ok := t.st.Enqueue(e)
	t.br.Enqueue(e)
	return ok
}
