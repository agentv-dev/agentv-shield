// Package config owns AgentV Shield's local paths, settings file and secrets
// held in the OS keystore.
package config

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/zalando/go-keyring"
	"go.yaml.in/yaml/v3"
)

const keyringService = "agentv"

// Config is persisted as config.yaml in the data dir (0600).
type Config struct {
	DeviceID string `yaml:"device_id"`
	// HookAddr is the loopback address for the hook ingest endpoint.
	HookAddr string `yaml:"hook_addr"`
	// HookToken is a write-only credential: it can submit events and get
	// decisions, nothing else. It necessarily lives in agent settings files.
	HookToken string `yaml:"hook_token"`
	// RuleModes overrides a rule's mode: watch | enforce | off.
	RuleModes map[string]string `yaml:"rule_modes,omitempty"`
	// HookTimeoutSec is written into agent hook configs.
	HookTimeoutSec int `yaml:"hook_timeout_sec"`
	// GatewayAddr is the loopback address of the HTTP(S) gateway. Empty
	// disables the gateway.
	GatewayAddr string `yaml:"gateway_addr"`
	// GatewayInspect lists extra DNS subtrees to TLS-inspect, on top of the
	// built-in LLM providers. Changing it requires `agentv ca rotate`.
	GatewayInspect []string `yaml:"gateway_inspect,omitempty"`
	// GatewayBypass lists hosts never TLS-inspected (tunnelled, metadata only).
	GatewayBypass []string `yaml:"gateway_bypass,omitempty"`
	// TrustedDomains are treated as known destinations (exfiltration rules
	// do not fire for them).
	TrustedDomains []string `yaml:"trusted_domains,omitempty"`
	// PauseTimeoutSec is how long a paused action waits for a decision.
	PauseTimeoutSec int `yaml:"pause_timeout_sec"`
	// PauseTimeoutAction is "stop" (default) or "allow".
	PauseTimeoutAction string `yaml:"pause_timeout_action"`
	// RetentionDays is how long events are kept (default 90).
	RetentionDays int `yaml:"retention_days,omitempty"`
	// SupplyChainLookups lets AgentV Shield ask a package's public registry
	// and OSV about packages an agent installs (only the package name and
	// pinned version are sent). Default on; off = offline checks only.
	SupplyChainLookups *bool `yaml:"supply_chain_lookups,omitempty"`
	// ProcessWatch follows CLI agents started normally (not through
	// `agentv run`) by sampling the process table. Local only.
	// Default on.
	ProcessWatch *bool `yaml:"process_watch,omitempty"`
	// ProdPatterns are regular expressions (case-insensitive) naming
	// production in kube contexts, cloud profiles, hosts and connection
	// strings. Empty: prod, production, prd, live as whole words.
	ProdPatterns []string `yaml:"prod_patterns,omitempty"`
}

// SupplyLookups reports whether registry/OSV lookups are on.
func (c *Config) SupplyLookups() bool { return c.SupplyChainLookups == nil || *c.SupplyChainLookups }

// WatchProcesses reports whether the agent process watcher runs.
func (c *Config) WatchProcesses() bool { return c.ProcessWatch == nil || *c.ProcessWatch }

// Retention returns the effective retention in days (1–3650, default 90).
func (c *Config) Retention() int {
	switch {
	case c.RetentionDays <= 0:
		return 90
	case c.RetentionDays > 3650:
		return 3650
	}
	return c.RetentionDays
}

// PauseTimeout returns the effective pause timeout.
func (c *Config) PauseTimeout() int {
	if c.PauseTimeoutSec <= 0 {
		return 60
	}
	if c.PauseTimeoutSec > 600 {
		return 600
	}
	return c.PauseTimeoutSec
}

// DefaultGatewayAddr is where the gateway listens unless configured.
const DefaultGatewayAddr = "127.0.0.1:47822"

// DataDir returns the per-user data directory.
func DataDir() (string, error) {
	if d := os.Getenv("AGENTV_HOME"); d != "" {
		return d, nil
	}
	switch runtime.GOOS {
	case "windows":
		if d := os.Getenv("LOCALAPPDATA"); d != "" {
			return filepath.Join(d, "AgentVShield"), nil
		}
	case "darwin":
		h, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(h, "Library", "Application Support", "AgentVShield"), nil
	}
	if d := os.Getenv("XDG_DATA_HOME"); d != "" {
		return filepath.Join(d, "agentv"), nil
	}
	h, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(h, ".local", "share", "agentv"), nil
}

func path(dir string) string { return filepath.Join(dir, "config.yaml") }

// LoadOrCreate reads config.yaml, creating it with fresh identifiers if absent.
func LoadOrCreate(dir string) (*Config, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(path(dir))
	if errors.Is(err, os.ErrNotExist) {
		c := &Config{DeviceID: randHex(16), HookAddr: "127.0.0.1:47821", HookToken: randHex(32), HookTimeoutSec: 3, GatewayAddr: DefaultGatewayAddr}
		return c, Save(dir, c)
	}
	if err != nil {
		return nil, err
	}
	var c Config
	if err := yaml.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("config.yaml: %w", err)
	}
	if c.HookTimeoutSec <= 0 {
		c.HookTimeoutSec = 3
	}
	if c.GatewayAddr == "" && !strings.Contains(string(b), "gateway_addr:") {
		// Config written by M1: enable the gateway at its default address.
		c.GatewayAddr = DefaultGatewayAddr
		_ = Save(dir, &c)
	}
	return &c, nil
}

// Load reads config.yaml without creating it.
func Load(dir string) (*Config, error) {
	b, err := os.ReadFile(path(dir))
	if err != nil {
		return nil, err
	}
	var c Config
	return &c, yaml.Unmarshal(b, &c)
}

func Save(dir string, c *Config) error {
	b, err := yaml.Marshal(c)
	if err != nil {
		return err
	}
	return writeSynced(path(dir), b)
}

// writeSynced replaces p in one step. The data reaches the disk before the
// rename, so a power cut leaves the old or the new file, never an empty one.
func writeSynced(p string, b []byte) error {
	tmp := p + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

const goodSuffix = ".last-good"

// LoadOrRecover is LoadOrCreate for agentvd: it keeps a copy of the last
// settings that worked, and goes back to them when config.yaml is damaged,
// rather than leaving the user unprotected. note says what happened.
func LoadOrRecover(dir string) (c *Config, note string, err error) {
	c, err = LoadOrCreate(dir)
	if err == nil && len(c.HookToken) >= 32 {
		if b, rerr := os.ReadFile(path(dir)); rerr == nil {
			if old, _ := os.ReadFile(path(dir) + goodSuffix); !bytes.Equal(old, b) {
				_ = writeSynced(path(dir)+goodSuffix, b)
			}
		}
		return c, "", nil
	}
	if err != nil {
		// Unreadable is not damaged: a permission problem needs the user.
		if _, rerr := os.ReadFile(path(dir)); rerr != nil {
			return nil, "", err
		}
	}
	kept := path(dir) + ".damaged-" + time.Now().Format("20060102-150405")
	if rerr := os.Rename(path(dir), kept); rerr != nil {
		return nil, "", errors.Join(err, rerr)
	}
	if b, rerr := os.ReadFile(path(dir) + goodSuffix); rerr == nil {
		var g Config
		if yaml.Unmarshal(b, &g) == nil && len(g.HookToken) >= 32 {
			if werr := writeSynced(path(dir), b); werr != nil {
				return nil, "", werr
			}
			c, err = LoadOrCreate(dir)
			return c, "The settings file was damaged. The last working settings were restored; the damaged file was kept as " + filepath.Base(kept) + ".", err
		}
	}
	c, err = LoadOrCreate(dir)
	return c, "The settings file was damaged and has been reset. Connect your agents again (agentv setup claude-code). The damaged file was kept as " + filepath.Base(kept) + ".", err
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// Secret returns a 32-byte secret from the OS keystore (Windows Credential
// Manager / macOS Keychain / Secret Service), creating it if needed. If no
// keystore is available (e.g. headless Linux) it falls back to a 0600 file
// in dir and reports keystore=false so `doctor` can warn.
func Secret(dir, name string) (secret []byte, keystore bool, err error) {
	// The key is asked for before anything else exists on a new machine.
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, false, err
	}
	marker := filepath.Join(dir, keystoreMarker)
	_, merr := os.Stat(marker)
	v, err := keyring.Get(keyringService, name)
	// At login the keystore can still be locked. If the keys are in there,
	// making new ones would lose the history and lock out the window.
	for i := 0; merr == nil && err != nil && !errors.Is(err, keyring.ErrNotFound); i++ {
		if i == keystoreTries {
			return nil, false, fmt.Errorf("your system's keystore holds AgentV Shield's keys but cannot be opened yet (is it locked?): %w", err)
		}
		time.Sleep(keystoreWait)
		v, err = keyring.Get(keyringService, name)
	}
	if err == nil {
		b, derr := base64.StdEncoding.DecodeString(v)
		if derr == nil && len(b) == 32 {
			if merr != nil {
				_ = os.WriteFile(marker, nil, 0o600)
			}
			return b, true, nil
		}
	}
	file := filepath.Join(dir, "."+name+".key")
	if b, err := os.ReadFile(file); err == nil {
		if k, derr := base64.StdEncoding.DecodeString(string(b)); derr == nil && len(k) == 32 {
			// prefer moving a file key into the keystore if it is available now
			if keyring.Set(keyringService, name, string(b)) == nil {
				_ = os.WriteFile(marker, nil, 0o600)
				_ = os.Remove(file)
				return k, true, nil
			}
			return k, false, nil
		}
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, false, err
	}
	enc := base64.StdEncoding.EncodeToString(k)
	if err := keyring.Set(keyringService, name, enc); err == nil {
		_ = os.WriteFile(marker, nil, 0o600)
		return k, true, nil
	} else {
		slog.Warn("OS keystore unavailable; using a 0600 key file", "err", err)
	}
	if err := os.WriteFile(file, []byte(enc), 0o600); err != nil {
		return nil, false, err
	}
	return k, false, nil
}

// keystoreMarker notes that the OS keystore has worked here before.
const keystoreMarker = ".keystore"

// How long to wait for a keystore that is locked (variables for tests).
var (
	keystoreTries = 6
	keystoreWait  = 500 * time.Millisecond
)

// DeleteSecrets removes AgentV Shield's keystore entries (uninstall).
func DeleteSecrets(names ...string) {
	for _, n := range names {
		_ = keyring.Delete(keyringService, n)
	}
}
