package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// Wrapping rewrites the stdio servers in an agent's MCP config file
// (Claude Code .mcp.json / ~/.claude.json, Claude Desktop, Cursor and
// Windsurf use "mcpServers"; VS Code .vscode/mcp.json uses "servers") so
// each runs as `agentv mcp wrap --name N -- <original command>`.
// The original entry is kept under OriginalKey so unwrapping is exact.

// OriginalKey stores the unwrapped entry inside a wrapped one.
const OriginalKey = "x-agentv-original"

// Change describes what Wrap/Unwrap did to one server.
type Change struct {
	Server string
	Action string // wrapped | unwrapped | skipped
	Note   string
}

// Wrap rewrites cfgPath to route stdio servers through exe. It writes a
// backup next to the file first. dryRun reports without writing.
func Wrap(cfgPath, exe string, dryRun bool) ([]Change, error) {
	return rewrite(cfgPath, dryRun, func(name string, s map[string]any) Change {
		if _, done := s[OriginalKey]; done {
			return Change{name, "skipped", "already wrapped"}
		}
		cmd, _ := s["command"].(string)
		if cmd == "" {
			kind, _ := s["type"].(string)
			return Change{name, "skipped", fmt.Sprintf("not a stdio server (type %q): use `agentv mcp http` for remote servers", kind)}
		}
		orig := map[string]any{}
		for k, v := range s {
			orig[k] = v
		}
		args := []any{"mcp", "wrap", "--name", name, "--", cmd}
		if a, ok := s["args"].([]any); ok {
			args = append(args, a...)
		}
		s["command"], s["args"], s[OriginalKey] = exe, args, orig
		return Change{name, "wrapped", cmd}
	})
}

// Unwrap restores the original entries.
func Unwrap(cfgPath string, dryRun bool) ([]Change, error) {
	return rewrite(cfgPath, dryRun, func(name string, s map[string]any) Change {
		orig, ok := s[OriginalKey].(map[string]any)
		if !ok {
			return Change{name, "skipped", "not wrapped"}
		}
		for k := range s {
			delete(s, k)
		}
		for k, v := range orig {
			s[k] = v
		}
		return Change{name, "unwrapped", ""}
	})
}

func rewrite(cfgPath string, dryRun bool, f func(string, map[string]any) Change) ([]Change, error) {
	if real, err := filepath.EvalSymlinks(cfgPath); err == nil {
		cfgPath = real // edit the file a link points to; keep the link
	}
	b, err := os.ReadFile(cfgPath)
	if err != nil {
		return nil, err
	}
	// Files written by Windows tools often start with a UTF-8 byte-order
	// mark; accept it and keep it.
	bom := []byte("\xef\xbb\xbf")
	hasBOM := bytes.HasPrefix(b, bom)
	var doc map[string]any
	if err := json.Unmarshal(bytes.TrimPrefix(b, bom), &doc); err != nil {
		return nil, fmt.Errorf("%s is not valid JSON: %w", cfgPath, err)
	}
	var changes []Change
	found := false
	for _, key := range []string{"mcpServers", "servers"} {
		servers, ok := doc[key].(map[string]any)
		if !ok {
			continue
		}
		found = true
		names := make([]string, 0, len(servers))
		for n := range servers {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			if s, ok := servers[n].(map[string]any); ok {
				changes = append(changes, f(n, s))
			}
		}
	}
	// Claude Code keeps per-project servers in ~/.claude.json under
	// projects.<dir>.mcpServers.
	if projects, ok := doc["projects"].(map[string]any); ok {
		for dir, pv := range projects {
			pm, _ := pv.(map[string]any)
			servers, ok := pm["mcpServers"].(map[string]any)
			if !ok {
				continue
			}
			found = true
			for n, sv := range servers {
				if s, ok := sv.(map[string]any); ok {
					c := f(n, s)
					c.Server = dir + ": " + n
					changes = append(changes, c)
				}
			}
		}
	}
	if !found {
		return nil, errors.New("no \"mcpServers\" or \"servers\" section found")
	}
	changed := false
	for _, c := range changes {
		if c.Action != "skipped" {
			changed = true
		}
	}
	if dryRun || !changed {
		return changes, nil
	}
	backup := fmt.Sprintf("%s.agentv-%s.bak", cfgPath, time.Now().Format("20060102-150405"))
	if err := os.WriteFile(backup, b, 0o600); err != nil {
		return nil, fmt.Errorf("backup: %w", err)
	}
	var out bytes.Buffer
	if hasBOM {
		out.Write(bom)
	}
	enc := json.NewEncoder(&out)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	st, _ := os.Stat(cfgPath)
	mode := os.FileMode(0o600)
	if st != nil {
		mode = st.Mode().Perm()
	}
	tmp := cfgPath + ".agentv-tmp"
	if err := os.WriteFile(tmp, out.Bytes(), mode); err != nil {
		return nil, err
	}
	return changes, os.Rename(tmp, cfgPath)
}
