package pipeline

import (
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/agentv-dev/agentv-shield/event"
	"github.com/agentv-dev/agentv-shield/rules/cmdparse"
)

// enrichExec adds facts rules cannot derive from the parsed command line
// alone: files the line downloads and whether it then runs them, and the
// Kubernetes context a kubectl/helm command targets.
func (p *Pipeline) enrichExec(details map[string]any, cmds []cmdparse.Command) map[string]any {
	set := func(k string, v any) {
		if details == nil {
			details = map[string]any{}
		}
		details[k] = v
	}
	if dl, ran := downloads(cmds); len(dl) > 0 {
		set("downloads", toAnyStrings(dl))
		set("downloaded_then_run", ran)
	}
	for _, c := range cmds {
		if c.Name != "kubectl" && c.Name != "helm" && c.Name != "oc" {
			continue
		}
		ctx := flagValue(c.Args, "--context", "--kube-context")
		if v, ok := details["kube_context"].(string); ok && ctx == "" {
			ctx = v
		}
		if ctx == "" && p.kubeContext != nil {
			ctx = p.kubeContext()
		}
		if ctx != "" {
			set("kube_context", ctx)
			set("kube_context_local", localKube.MatchString(strings.ToLower(ctx)))
		}
		break
	}
	return details
}

var localKube = regexp.MustCompile(`^(kind-|minikube|docker-desktop|docker-for-desktop|k3d-|rancher-desktop|orbstack|colima|microk8s|k3s-local|localhost|local$|dev-local)`)

// flagValue returns the value of --name=v or --name v.
func flagValue(args []string, names ...string) string {
	for i, a := range args {
		for _, n := range names {
			if strings.HasPrefix(a, n+"=") {
				return strings.TrimPrefix(a, n+"=")
			}
			if a == n && i+1 < len(args) {
				return args[i+1]
			}
		}
	}
	return ""
}

var interpreters = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "python": true, "python3": true, "node": true,
	"powershell": true, "pwsh": true, "start-process": true, "saps": true, "start": true, "msiexec": true, "cmd": true,
	"rundll32": true, "regsvr32": true, "&": true, ".": true, "source": true, "chmod": true, "invoke-item": true, "ii": true, "open": true, "xdg-open": true, "perl": true, "ruby": true}

// downloads lists the base names of files a line fetches (curl -o/-O,
// wget, Invoke-WebRequest -OutFile, certutil, BITS) and reports whether a
// later command in the line runs or makes executable one of them.
func downloads(cmds []cmdparse.Command) ([]string, bool) {
	var names []string
	ran := false
	for i, c := range cmds {
		var out []string
		switch c.Name {
		case "curl":
			out = curlOutputs(c.Args)
		case "wget":
			if o := flagValue(c.Args, "-O", "--output-document"); o != "" && o != "-" {
				out = []string{o}
			} else if u := lastURL(c.Args); u != "" {
				out = []string{urlBase(u)}
			}
		case "iwr", "invoke-webrequest", "irm", "invoke-restmethod", "curl.exe", "wget.exe":
			if o := flagValue(lowerFlags(c.Args), "-outfile"); o != "" {
				out = []string{o}
			}
		case "certutil":
			for _, a := range c.Args {
				if strings.EqualFold(a, "-urlcache") || strings.EqualFold(a, "/urlcache") {
					out = []string{c.Args[len(c.Args)-1]}
				}
			}
		case "start-bitstransfer", "bitsadmin":
			if o := flagValue(lowerFlags(c.Args), "-destination"); o != "" {
				out = []string{o}
			} else if len(c.Args) > 0 && c.Name == "bitsadmin" {
				out = []string{c.Args[len(c.Args)-1]}
			}
		case "aria2c":
			if o := flagValue(c.Args, "-o", "--out"); o != "" {
				out = []string{o}
			}
		}
		for _, o := range out {
			b := strings.ToLower(base(o))
			if b == "" || b == "." || b == "/" {
				continue
			}
			names = append(names, b)
			for _, later := range cmds[i+1:] {
				ln := strings.ToLower(base(later.Name))
				if ln == b || strings.TrimSuffix(ln, ".exe") == strings.TrimSuffix(b, ".exe") {
					ran = true
				}
				if interpreters[later.Name] {
					for _, a := range later.Args {
						if strings.ToLower(base(a)) == b {
							ran = true
						}
					}
				}
			}
		}
	}
	return names, ran
}

func curlOutputs(args []string) []string {
	var out []string
	remote := false
	for i, a := range args {
		switch {
		case a == "-o" || a == "--output":
			if i+1 < len(args) && args[i+1] != "-" {
				out = append(out, args[i+1])
			}
		case strings.HasPrefix(a, "--output="):
			out = append(out, strings.TrimPrefix(a, "--output="))
		case a == "-O" || a == "--remote-name":
			remote = true
		case len(a) > 1 && a[0] == '-' && a[1] != '-':
			// Combined short flags: the value of a trailing o follows.
			if strings.HasSuffix(a, "o") && i+1 < len(args) {
				out = append(out, args[i+1])
			} else if strings.Contains(a, "O") {
				remote = true
			}
		}
	}
	if remote {
		if u := lastURL(args); u != "" {
			out = append(out, urlBase(u))
		}
	}
	return out
}

func lowerFlags(args []string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		if strings.HasPrefix(a, "-") {
			out[i] = strings.ToLower(a)
		} else {
			out[i] = a
		}
	}
	return out
}

func lastURL(args []string) string {
	for i := len(args) - 1; i >= 0; i-- {
		if strings.HasPrefix(args[i], "http://") || strings.HasPrefix(args[i], "https://") || strings.HasPrefix(args[i], "ftp://") {
			return args[i]
		}
	}
	return ""
}

func urlBase(u string) string {
	if i := strings.IndexAny(u, "?#"); i >= 0 {
		u = u[:i]
	}
	return path.Base(u)
}

func base(p string) string { return path.Base(strings.ReplaceAll(p, `\`, "/")) }

func toAnyStrings(s []string) []any {
	out := make([]any, len(s))
	for i, v := range s {
		out[i] = v
	}
	return out
}

// KubeContextReader returns the current context of the user's kubeconfig
// (only the current-context line is read), cached for a few seconds.
func KubeContextReader(home string) func() string {
	var mu sync.Mutex
	var at time.Time
	var cached string
	return func() string {
		mu.Lock()
		defer mu.Unlock()
		if time.Since(at) < 10*time.Second {
			return cached
		}
		at, cached = time.Now(), ""
		file := filepath.Join(home, ".kube", "config")
		if k := os.Getenv("KUBECONFIG"); k != "" {
			file = filepath.SplitList(k)[0]
		}
		b, err := os.ReadFile(file)
		if err != nil || len(b) > 4<<20 {
			return ""
		}
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "current-context:") {
				cached = strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "current-context:")), `"'`)
				break
			}
		}
		return cached
	}
}

// hookWindow is how long a command reported by an agent's own hooks
// suppresses rules on the same command seen by process sampling
// (`agentv run` around a hooked agent sees both).
const hookWindow = 20 * time.Second

type seenCmd struct {
	raw string
	at  time.Time
}

func (p *Pipeline) rememberHookCommand(raw string) {
	raw = strings.TrimSpace(raw)
	if len(raw) < 3 {
		return
	}
	p.hookMu.Lock()
	defer p.hookMu.Unlock()
	if len(p.hookCmds) >= 64 {
		p.hookCmds = p.hookCmds[1:]
	}
	p.hookCmds = append(p.hookCmds, seenCmd{raw, time.Now()})
}

// CoveredByHook reports whether raw is a command an agent's hooks reported
// in the last 20 s (the process watcher then does not record it again).
func (p *Pipeline) CoveredByHook(raw string) bool {
	return p.coveredByHook(Capture{Layer: "process"}, strings.TrimSpace(raw))
}

// coveredByHook reports whether a process-layer exec is a command the
// hooks already reported (and judged) moments ago.
func (p *Pipeline) coveredByHook(c Capture, raw string) bool {
	if c.Layer != "process" || raw == "" {
		return false
	}
	p.hookMu.Lock()
	defer p.hookMu.Unlock()
	for i := len(p.hookCmds) - 1; i >= 0; i-- {
		h := p.hookCmds[i]
		if time.Since(h.at) > hookWindow {
			break
		}
		if strings.Contains(raw, h.raw) {
			return true
		}
	}
	return false
}

// contentKeys hold file content an edit wrote. Rules see them; storage
// keeps only sizes (the privacy promise: metadata, not code).
var contentKeys = []string{"text", "old_text", "removed_lines", "added_lines"}

func stripContent(d map[string]any) map[string]any {
	if d == nil {
		return d
	}
	found := false
	for _, k := range contentKeys {
		if _, ok := d[k]; ok {
			found = true
		}
	}
	if !found {
		return d
	}
	out := make(map[string]any, len(d))
	for k, v := range d {
		out[k] = v
	}
	if t, ok := d["text"].(string); ok {
		out["text_bytes"] = len(t)
	}
	for _, k := range contentKeys {
		delete(out, k)
	}
	return out
}

func setKey(d map[string]any, k string, v any) map[string]any {
	if d == nil {
		d = map[string]any{}
	}
	d[k] = v
	return d
}

// crossLayerWindow: the same finding on the same target reported by two
// capture layers (Claude Code hooks and the MCP proxy both see an MCP
// call) within this window is reported once.
const crossLayerWindow = 20 * time.Second

type finding struct {
	layer string
	at    time.Time
}

// dedupeAcrossLayers drops hits another layer reported moments ago,
// recording them in details.also_reported_by. Repeats from the same layer
// (the agent did it twice) are kept.
func (p *Pipeline) dedupeAcrossLayers(c Capture, target string, hits []event.RuleHit, details map[string]any) ([]event.RuleHit, map[string]any) {
	if len(hits) == 0 {
		return hits, details
	}
	p.findMu.Lock()
	defer p.findMu.Unlock()
	if p.findings == nil || len(p.findings) > 4096 {
		p.findings = map[string]finding{}
	}
	kept := hits[:0:0]
	var dup []any
	for _, h := range hits {
		key := h.ID + "\x00" + c.Workspace + "\x00" + target
		if f, ok := p.findings[key]; ok && f.layer != string(c.Layer) && time.Since(f.at) < crossLayerWindow {
			dup = append(dup, map[string]any{"rule": h.ID, "layer": f.layer})
			continue
		}
		p.findings[key] = finding{string(c.Layer), time.Now()}
		kept = append(kept, h)
	}
	if len(dup) > 0 {
		details = setKey(details, "also_reported_by", dup)
	}
	return kept, details
}

// sessWorkspaceTTL bounds how long a session keeps its workspace for
// events that arrive without one (LLM calls seen by the gateway).
const sessWorkspaceTTL = 12 * time.Hour

type sessWorkspace struct {
	dir string
	at  time.Time
}

// sessionWorkspace remembers the workspace of each session and fills it in
// for the session's events that carry none, so an IDE filtering by folder
// also sees the session's LLM calls and their cost.
func (p *Pipeline) sessionWorkspace(session, ws string) string {
	if session == "" {
		return ws
	}
	now := time.Now()
	p.wsMu.Lock()
	defer p.wsMu.Unlock()
	if ws != "" {
		if p.sessWS == nil {
			p.sessWS = map[string]sessWorkspace{}
		}
		if len(p.sessWS) >= 2000 {
			for k, v := range p.sessWS {
				if now.Sub(v.at) > sessWorkspaceTTL {
					delete(p.sessWS, k)
				}
			}
			if len(p.sessWS) >= 2000 {
				p.sessWS = map[string]sessWorkspace{}
			}
		}
		p.sessWS[session] = sessWorkspace{ws, now}
		return ws
	}
	if v, ok := p.sessWS[session]; ok && now.Sub(v.at) <= sessWorkspaceTTL {
		return v.dir
	}
	return ""
}
