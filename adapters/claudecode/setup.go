package claudecode

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// HookEvents are the Claude Code events AgentV Shield subscribes to.
var HookEvents = []string{"PreToolUse", "PostToolUse", "PostToolUseFailure", "UserPromptSubmit", "SessionStart", "SessionEnd", "ConfigChange"}

const marker = "X-AgentVShield"

// HookPath is the daemon route Claude Code posts to.
const HookPath = "/v1/hooks/claude-code"

// UserSettingsPath returns ~/.claude/settings.json.
func UserSettingsPath() (string, error) {
	h, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(h, ".claude", "settings.json"), nil
}

// ProjectSettingsPath returns <dir>/.claude/settings.local.json (not committed).
func ProjectSettingsPath(dir string) string {
	return filepath.Join(dir, ".claude", "settings.local.json")
}

// CommandEvents do not accept http hooks (verified in Claude Code 2.1.353's
// debug log: "HTTP hooks are not supported for SessionStart"); for these we
// register `agentv hook claude-code` as an exec-form command hook.
var CommandEvents = map[string]bool{"SessionStart": true}

// Install merges AgentV Shield's hooks into the settings file at path,
// preserving every other key and any other hooks. Idempotent. A one-time
// backup is written next to the file before the first change. cliPath is
// the absolute path of the agentv binary (for command hooks).
//
// PreToolUse gets PreToolTimeout(pauseSec) instead of timeoutSec: when a
// rule in Enforce mode pauses an action, the daemon holds the request until
// the user decides, and Claude Code must not give up first (a timed-out
// hook lets the action run).
func Install(path, baseURL, token string, timeoutSec int, cliPath string, pauseSec ...int) error {
	s, err := readSettings(path)
	if err != nil {
		return err
	}
	if _, err := os.Stat(path); err == nil {
		bak := path + ".agentv-bak"
		if _, err := os.Stat(bak); errors.Is(err, os.ErrNotExist) {
			b, _ := os.ReadFile(path)
			if err := os.WriteFile(bak, b, 0o600); err != nil {
				return err
			}
		}
	}
	hooks, _ := s["hooks"].(map[string]any)
	if hooks == nil {
		hooks = map[string]any{}
	}
	removeOurs(hooks)
	for _, ev := range HookEvents {
		handler := map[string]any{
			"type":    "http",
			"url":     strings.TrimRight(baseURL, "/") + HookPath,
			"timeout": timeoutSec,
			"headers": map[string]any{"Authorization": "Bearer " + token, marker: "1"},
		}
		if ev == "PreToolUse" && len(pauseSec) > 0 && pauseSec[0] > 0 {
			handler["timeout"] = PreToolTimeout(pauseSec[0])
		}
		if CommandEvents[ev] {
			handler = map[string]any{"type": "command", "command": cliPath, "args": []any{"hook", "claude-code"}, "timeout": timeoutSec + 2}
		}
		group := map[string]any{"hooks": []any{handler}}
		if ev == "PreToolUse" || ev == "PostToolUse" || ev == "PostToolUseFailure" {
			group["matcher"] = "*"
		}
		list, _ := hooks[ev].([]any)
		hooks[ev] = append(list, group)
	}
	s["hooks"] = hooks
	return writeSettings(path, s)
}

// Uninstall removes only AgentV Shield's hooks from the settings file.
func Uninstall(path string) error {
	s, err := readSettings(path)
	if err != nil {
		return err
	}
	if hooks, ok := s["hooks"].(map[string]any); ok {
		removeOurs(hooks)
		if len(hooks) == 0 {
			delete(s, "hooks")
		}
	}
	return writeSettings(path, s)
}

// Status describes what the settings file at path contains.
type Status struct {
	Path           string
	Exists         bool
	InstalledFor   []string // events with an AgentV Shield hook
	URL            string
	DisableAllHook bool
}

func Check(path string) (Status, error) {
	st := Status{Path: path}
	if _, err := os.Stat(path); err != nil {
		return st, nil
	}
	st.Exists = true
	s, err := readSettings(path)
	if err != nil {
		return st, err
	}
	if v, ok := s["disableAllHooks"].(bool); ok && v {
		st.DisableAllHook = true
	}
	hooks, _ := s["hooks"].(map[string]any)
	for ev, v := range hooks {
		list, _ := v.([]any)
		for _, g := range list {
			if url := ourURL(g); url != "" {
				st.InstalledFor = append(st.InstalledFor, ev)
				if strings.HasPrefix(url, "http") {
					st.URL = url
				}
			}
		}
	}
	return st, nil
}

func ourURL(group any) string {
	gm, _ := group.(map[string]any)
	hs, _ := gm["hooks"].([]any)
	for _, h := range hs {
		hm, _ := h.(map[string]any)
		if headers, ok := hm["headers"].(map[string]any); ok {
			if _, ok := headers[marker]; ok {
				u, _ := hm["url"].(string)
				return u
			}
		}
		// command-form hook: <path to agentv> hook claude-code
		if cmd, _ := hm["command"].(string); cmd != "" {
			args, _ := hm["args"].([]any)
			if len(args) == 2 && args[0] == "hook" && args[1] == "claude-code" && strings.Contains(strings.ToLower(filepath.Base(cmd)), "agentv") {
				return "cmd:" + cmd
			}
		}
	}
	return ""
}

func removeOurs(hooks map[string]any) {
	for ev, v := range hooks {
		list, _ := v.([]any)
		kept := list[:0:0]
		for _, g := range list {
			if ourURL(g) == "" {
				kept = append(kept, g)
			}
		}
		if len(kept) == 0 {
			delete(hooks, ev)
		} else {
			hooks[ev] = kept
		}
	}
}

func readSettings(path string) (map[string]any, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]any{}, nil
	}
	if err != nil {
		return nil, err
	}
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf")) // Windows tools often add this mark
	if strings.TrimSpace(string(b)) == "" {
		return map[string]any{}, nil
	}
	var s map[string]any
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("%s is not valid JSON (left unchanged): %w", path, err)
	}
	return s, nil
}

func writeSettings(path string, s map[string]any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	// Edit the file a link points to (dotfiles repositories); keep the link.
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	}
	mode := os.FileMode(0o600)
	if st, err := os.Stat(path); err == nil {
		mode = st.Mode().Perm()
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false) // keep the user's own "a && b" readable
	if err := enc.Encode(s); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b.Bytes(), mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Gateway environment variables written into Claude Code's settings "env".
const (
	envProxy   = "HTTPS_PROXY"
	envNoProxy = "NO_PROXY"
	envCA      = "NODE_EXTRA_CA_CERTS"
)

// NoProxy keeps loopback traffic (including AgentV Shield's own hook
// endpoint) off the gateway.
const NoProxy = "localhost,127.0.0.1,::1"

// InstallGatewayEnv routes Claude Code's network traffic through the
// gateway by setting HTTPS_PROXY, NO_PROXY and NODE_EXTRA_CA_CERTS in the
// settings file's "env" block. It refuses to replace a proxy or CA bundle
// the user already configured (chaining to an upstream proxy is not
// supported yet).
func InstallGatewayEnv(path, proxyURL, caPath string) error {
	s, err := readSettings(path)
	if err != nil {
		return err
	}
	env, _ := s["env"].(map[string]any)
	if env == nil {
		env = map[string]any{}
	}
	for k, want := range map[string]string{envProxy: proxyURL, envCA: caPath} {
		if cur, ok := env[k].(string); ok && cur != "" && cur != want && !sameGateway(k, cur, want) {
			return fmt.Errorf("%s already sets %s=%q; AgentV Shield will not replace it (upstream proxy chaining / CA bundles are not supported yet)", path, k, cur)
		}
	}
	env[envProxy], env[envCA] = proxyURL, caPath
	if cur, _ := env[envNoProxy].(string); cur == "" {
		env[envNoProxy] = NoProxy
	} else if !strings.Contains(cur, "127.0.0.1") {
		env[envNoProxy] = cur + "," + NoProxy
	}
	s["env"] = env
	return writeSettings(path, s)
}

// sameGateway reports whether an existing value was written by Agent
// Shield for the same gateway (e.g. an older URL format), so re-running
// setup can update it.
func sameGateway(key, cur, want string) bool {
	switch key {
	case envProxy:
		c, err1 := url.Parse(cur)
		w, err2 := url.Parse(want)
		return err1 == nil && err2 == nil && c.Host == w.Host && c.User.Username() == w.User.Username()
	case envCA:
		return strings.EqualFold(filepath.Base(cur), filepath.Base(want)) && strings.EqualFold(filepath.Base(filepath.Dir(cur)), "ca")
	}
	return false
}

// UninstallGatewayEnv removes the gateway variables if they still hold the
// values AgentV Shield wrote.
func UninstallGatewayEnv(path, proxyURL, caPath string) error {
	s, err := readSettings(path)
	if err != nil {
		return err
	}
	env, _ := s["env"].(map[string]any)
	if env == nil {
		return nil
	}
	if cur, _ := env[envProxy].(string); cur == proxyURL || sameGateway(envProxy, cur, proxyURL) {
		delete(env, envProxy)
	}
	if env[envCA] == caPath {
		delete(env, envCA)
	}
	if env[envNoProxy] == NoProxy {
		delete(env, envNoProxy)
	} else if cur, ok := env[envNoProxy].(string); ok {
		env[envNoProxy] = strings.TrimSuffix(cur, ","+NoProxy)
	}
	if len(env) == 0 {
		delete(s, "env")
	}
	return writeSettings(path, s)
}

// GatewayEnv reports the proxy and CA variables a settings file sets.
func GatewayEnv(path string) (proxy, caPath string) {
	s, err := readSettings(path)
	if err != nil {
		return "", ""
	}
	env, _ := s["env"].(map[string]any)
	proxy, _ = env[envProxy].(string)
	caPath, _ = env[envCA].(string)
	return
}

// PreToolTimeout is the PreToolUse hook timeout for a given pause timeout.
func PreToolTimeout(pauseSec int) int { return pauseSec + 15 }

// PreToolUseTimeout returns the timeout of AgentV Shield's PreToolUse hook
// in the settings file (0 if absent).
func PreToolUseTimeout(path string) int {
	s, err := readSettings(path)
	if err != nil {
		return 0
	}
	hooks, _ := s["hooks"].(map[string]any)
	list, _ := hooks["PreToolUse"].([]any)
	for _, g := range list {
		if ourURL(g) == "" {
			continue
		}
		gm, _ := g.(map[string]any)
		hs, _ := gm["hooks"].([]any)
		for _, h := range hs {
			hm, _ := h.(map[string]any)
			if t, ok := hm["timeout"].(float64); ok {
				return int(t)
			}
		}
	}
	return 0
}
