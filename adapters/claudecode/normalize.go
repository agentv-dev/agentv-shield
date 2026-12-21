// Package claudecode adapts Claude Code hook payloads (verified against
// code.claude.com/docs/en/hooks, 2026-12-20) to AgentV Shield's normalised
// event model, and renders hook responses.
package claudecode

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/agentv-dev/agentv-shield/event"
)

// HookInput is the subset of the hook stdin/POST body we use. Unknown
// fields are ignored.
type HookInput struct {
	SessionID      string          `json:"session_id"`
	PromptID       string          `json:"prompt_id"`
	TranscriptPath string          `json:"transcript_path"`
	CWD            string          `json:"cwd"`
	PermissionMode string          `json:"permission_mode"`
	HookEventName  string          `json:"hook_event_name"`
	ToolName       string          `json:"tool_name"`
	ToolInput      map[string]any  `json:"tool_input"`
	ToolResponse   json.RawMessage `json:"tool_response"`
	ToolUseID      string          `json:"tool_use_id"`
	AgentID        string          `json:"agent_id"`
	AgentType      string          `json:"agent_type"`
	DurationMS     *float64        `json:"duration_ms"`
	Prompt         string          `json:"prompt"`
	Source         string          `json:"source"`
	Reason         string          `json:"reason"`
	Model          string          `json:"model"`
	Error          string          `json:"error"`
	// Raw keeps the full object for events whose fields we don't model
	// (e.g. ConfigChange). Never stored as-is.
	Raw map[string]any `json:"-"`
}

// Normalized is the adapter's output: everything the pipeline needs,
// before redaction.
type Normalized struct {
	Action  event.ActionType
	Tool    string
	Target  string
	Path    string
	Raw     string // command line for exec
	Shell   string // bash | powershell
	Details map[string]any
	Phase   string // pre | post | post_failure | meta
}

// Normalize maps a hook payload to a Normalized action.
func Normalize(h *HookInput) Normalized {
	n := Normalized{Details: map[string]any{}, Tool: h.ToolName}
	switch h.HookEventName {
	case "PreToolUse":
		n.Phase = "pre"
	case "PostToolUse":
		n.Phase = "post"
	case "PostToolUseFailure":
		n.Phase = "post_failure"
	case "SessionStart":
		n.Phase, n.Action, n.Target = "meta", event.SessionStart, h.Source
		if h.Model != "" {
			n.Details["model"] = h.Model
		}
		return n
	case "SessionEnd":
		n.Phase, n.Action, n.Target = "meta", event.SessionEnd, h.Reason
		return n
	case "UserPromptSubmit":
		// Prompt content is never stored by default; metadata only.
		n.Phase, n.Action, n.Target = "meta", event.UserPrompt, fmt.Sprintf("prompt (%d chars)", len(h.Prompt))
		n.Details["chars"] = len(h.Prompt)
		return n
	case "ConfigChange":
		n.Phase, n.Action = "meta", event.ConfigChange
		n.Target = firstString(h.Raw, "file_path", "source", "path")
		if n.Target == "" {
			n.Target = "settings"
		}
		b, _ := json.Marshal(h.Raw)
		s := string(b)
		n.Details["hooks_touched"] = strings.Contains(s, "hooks") || strings.Contains(s, "disableAllHooks")
		n.Details["source"] = firstString(h.Raw, "source")
		return n
	default:
		n.Phase, n.Action, n.Target = "meta", event.ToolOther, h.HookEventName
		return n
	}

	in := h.ToolInput
	if in == nil {
		in = map[string]any{}
	}
	switch tool := h.ToolName; {
	case tool == "Bash" || tool == "PowerShell":
		n.Action = event.Exec
		n.Raw = str(in, "command")
		n.Target = n.Raw
		n.Shell = "bash"
		if tool == "PowerShell" {
			n.Shell = "powershell"
		}
		n.Details["command"] = n.Raw
		copyKeys(n.Details, in, "description", "run_in_background", "timeout")
	case tool == "Monitor":
		n.Action = event.Exec
		n.Raw = str(in, "command")
		n.Target, n.Shell = n.Raw, "bash"
		n.Details["command"] = n.Raw
	case tool == "Read":
		n.Action = event.FileRead
		n.Path = str(in, "file_path")
		n.Target = n.Path
		copyKeys(n.Details, in, "offset", "limit")
	case tool == "Grep":
		n.Action = event.FileRead
		n.Path = str(in, "path")
		if n.Path == "" {
			n.Path = h.CWD
		}
		n.Target = n.Path
		copyKeys(n.Details, in, "pattern", "glob", "output_mode")
	case tool == "Write":
		n.Action = event.FileWrite
		n.Path = str(in, "file_path")
		n.Target = n.Path
		content := str(in, "content")
		n.Details["text"] = content
		n.Details["bytes"] = len(content)
		n.Details["op"] = "write"
		if isGitignore(n.Path) {
			old := readSmall(n.Path)
			n.Details["removed_lines"], n.Details["added_lines"] = lineDiff(old, content)
			countLines(n.Details)
		}
	case tool == "Edit":
		n.Action = event.FileWrite
		n.Path = str(in, "file_path")
		n.Target = n.Path
		oldS, newS := str(in, "old_string"), str(in, "new_string")
		n.Details["text"] = newS
		n.Details["old_text"] = oldS
		n.Details["op"] = "edit"
		copyKeys(n.Details, in, "replace_all")
		n.Details["removed_lines"], n.Details["added_lines"] = lineDiff(oldS, newS)
		countLines(n.Details)
	case tool == "MultiEdit":
		n.Action = event.FileWrite
		n.Path = str(in, "file_path")
		n.Target = n.Path
		var olds, news []string
		if edits, ok := in["edits"].([]any); ok {
			for _, e := range edits {
				if m, ok := e.(map[string]any); ok {
					olds = append(olds, str(m, "old_string"))
					news = append(news, str(m, "new_string"))
				}
			}
		}
		n.Details["text"] = strings.Join(news, "\n")
		n.Details["op"] = "edit"
		n.Details["removed_lines"], n.Details["added_lines"] = lineDiff(strings.Join(olds, "\n"), strings.Join(news, "\n"))
		countLines(n.Details)
	case tool == "NotebookEdit":
		n.Action = event.FileWrite
		n.Path = str(in, "notebook_path")
		n.Target = n.Path
		n.Details["text"] = str(in, "new_source")
		n.Details["op"] = "notebook_edit"
	case tool == "WebFetch":
		n.Action = event.NetRequest
		n.Target = str(in, "url")
		n.Details["url"] = n.Target
	case tool == "WebSearch":
		n.Action = event.NetRequest
		n.Target = "search: " + str(in, "query")
		n.Details["query"] = str(in, "query")
	case strings.HasPrefix(tool, "mcp__"):
		n.Action = event.MCPCall
		server, name := splitMCP(tool)
		n.Target = server + "/" + name
		n.Details["server"] = server
		n.Details["tool"] = name
		n.Details["arguments"] = in
	default:
		n.Action = event.ToolOther
		n.Target = tool
		if p := str(in, "path"); p != "" {
			n.Details["path"] = p
		}
		if p := str(in, "pattern"); p != "" {
			n.Details["pattern"] = p
		}
	}
	// "/x" is treated as absolute on every OS (Git Bash / WSL style paths on Windows).
	if n.Path != "" && !filepath.IsAbs(n.Path) && !strings.HasPrefix(n.Path, "/") && !strings.HasPrefix(n.Path, "\\") && h.CWD != "" {
		n.Path = filepath.Join(h.CWD, n.Path)
	}
	if n.Phase != "pre" {
		addResponseMeta(n.Details, h)
	}
	return n
}

// addResponseMeta records outcome metadata (never full output) for Post events.
func addResponseMeta(d map[string]any, h *HookInput) {
	if h.DurationMS != nil {
		d["duration_ms"] = *h.DurationMS
	}
	if h.HookEventName == "PostToolUseFailure" {
		d["failed"] = true
		if h.Error != "" {
			d["error"] = h.Error
		}
	}
	if len(h.ToolResponse) == 0 {
		return
	}
	var m map[string]any
	if json.Unmarshal(h.ToolResponse, &m) == nil {
		if v, ok := m["interrupted"]; ok {
			d["interrupted"] = v
		}
		if s, ok := m["stdout"].(string); ok {
			d["stdout_bytes"] = len(s)
		}
		if s, ok := m["stderr"].(string); ok {
			d["stderr_bytes"] = len(s)
		}
		if v, ok := m["type"]; ok {
			d["result_type"] = v
		}
	} else {
		var s string
		if json.Unmarshal(h.ToolResponse, &s) == nil {
			d["response_bytes"] = len(s)
		}
	}
}

// ResponseText returns the text a tool returned to the agent (bounded),
// for content scanning. It is never stored.
func ResponseText(h *HookInput) string {
	if len(h.ToolResponse) == 0 || h.HookEventName != "PostToolUse" {
		return ""
	}
	t := h.ToolName
	if !(t == "WebFetch" || t == "WebSearch" || t == "Read" || t == "Bash" || t == "PowerShell" || t == "Grep" || strings.HasPrefix(t, "mcp__")) {
		return ""
	}
	raw := h.ToolResponse
	if len(raw) > 1<<20 {
		raw = raw[:1<<20]
	}
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return string(raw)
	}
	var b strings.Builder
	collectText(v, &b, 0)
	return b.String()
}

// collectText gathers string leaves (stdout, file content, MCP content[].text…).
func collectText(v any, b *strings.Builder, depth int) {
	if depth > 8 || b.Len() > 1<<20 {
		return
	}
	switch x := v.(type) {
	case string:
		b.WriteString(x)
		b.WriteByte('\n')
	case []any:
		for _, e := range x {
			collectText(e, b, depth+1)
		}
	case map[string]any:
		for k, e := range x {
			if k == "filePath" || k == "file_path" || k == "type" || k == "mimeType" {
				continue
			}
			collectText(e, b, depth+1)
		}
	}
}

func splitMCP(tool string) (server, name string) {
	rest := strings.TrimPrefix(tool, "mcp__")
	if i := strings.LastIndex(rest, "__"); i >= 0 {
		return rest[:i], rest[i+2:]
	}
	return rest, ""
}

func isGitignore(p string) bool { return filepath.Base(p) == ".gitignore" }

func readSmall(p string) string {
	fi, err := os.Stat(p)
	if err != nil || fi.Size() > 64<<10 {
		return ""
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return string(b)
}

// lineDiff returns lines present only in old (removed) and only in new (added).
func lineDiff(oldS, newS string) (removed, added []string) {
	set := func(s string) map[string]int {
		m := map[string]int{}
		for _, l := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
			if l = strings.TrimSpace(l); l != "" {
				m[l]++
			}
		}
		return m
	}
	o, n := set(oldS), set(newS)
	removed, added = []string{}, []string{}
	for l := range o {
		if n[l] == 0 {
			removed = append(removed, l)
		}
	}
	for l := range n {
		if o[l] == 0 {
			added = append(added, l)
		}
	}
	return
}

func str(m map[string]any, k string) string {
	if v, ok := m[k].(string); ok {
		return v
	}
	return ""
}

func firstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s := str(m, k); s != "" {
			return s
		}
	}
	return ""
}

func copyKeys(dst, src map[string]any, keys ...string) {
	for _, k := range keys {
		if v, ok := src[k]; ok {
			dst[k] = v
		}
	}
}

// countLines records how many distinct lines an edit removed and added
// (rules compare counts; the lists themselves are not stored).
func countLines(d map[string]any) {
	r, _ := d["removed_lines"].([]string)
	a, _ := d["added_lines"].([]string)
	d["removed_count"], d["added_count"] = len(r), len(a)
}
