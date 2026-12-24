// Package agentwatch finds CLI coding agents that were started normally
// (not through `agentv run`) and follows their process trees, so
// every command an agent runs is recorded even without hooks or a wrapper.
//
// It samples the process table without privileges: the agent list every
// Scan interval, each agent's descendants every Sample interval. Processes
// that live shorter than the sample interval can be missed; the optional
// privileged sensor (ETW on Windows) closes that gap.
package agentwatch

import (
	"context"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/agentv-dev/agentv-shield/internal/proctree"
)

// Agent images, matched on the executable's base name (lower case, no .exe).
var agentImages = map[string]string{
	"claude": "claude-code", "codex": "codex-cli", "gemini": "gemini-cli", "aider": "aider",
	"opencode": "opencode", "goose": "goose", "amp": "amp", "qwen": "qwen-code",
	"copilot": "copilot-cli", "cursor-agent": "cursor-cli", "crush": "crush", "cline": "cline-cli",
}

// Interpreters whose command line names the agent package.
var interpreters = map[string]bool{"node": true, "bun": true, "deno": true, "python": true, "python3": true, "pythonw": true, "py": true}

var argMarks = []struct{ mark, agent string }{
	{"@anthropic-ai/claude-code", "claude-code"}, {"@openai/codex", "codex-cli"}, {"@google/gemini-cli", "gemini-cli"},
	{"@github/copilot", "copilot-cli"}, {"@qwen-code/", "qwen-code"}, {"opencode-ai", "opencode"},
	{"@sourcegraph/amp", "amp"}, {"/aider ", "aider"}, {"-m aider", "aider"},
}

// Desktop apps that share an agent's image name (the Claude desktop app
// is claude.exe too) are not agents.
var notAgentPaths = []string{`\anthropicclaude\`, `/claude.app/contents/macos/`, `\windowsapps\`}

// Noisy helper processes that say nothing about what the agent did.
var noisy = map[string]bool{"conhost": true, "openconsole": true}

// Noisy reports whether an image name is a console helper.
func Noisy(name string) bool { return noisy[base(name)] }

// appHelper reports a process started from a desktop app's own install
// folder (the Claude desktop app's MCP and helper processes): plumbing,
// not a command the agent chose to run.
func appHelper(p proctree.Proc) bool {
	exe := strings.ToLower(strings.ReplaceAll(p.Exe, "/", `\`))
	unix := strings.ToLower(p.Exe)
	for _, bad := range notAgentPaths {
		if strings.Contains(exe, bad) || strings.Contains(unix, bad) {
			return true
		}
	}
	return false
}

func base(name string) string {
	return strings.TrimSuffix(strings.ToLower(filepath.Base(strings.ReplaceAll(name, `\`, "/"))), ".exe")
}

// versionName matches programs named after their version (see Detect).
var versionName = regexp.MustCompile(`^\d+\.\d+\.\d+`)

// calledAs returns the first argument of a command line: the name a program
// was started by.
func calledAs(line string) string {
	line = strings.TrimSpace(line)
	if line == "" {
		return ""
	}
	if q := line[0]; q == '"' || q == '\'' {
		if i := strings.IndexByte(line[1:], q); i >= 0 {
			return line[1 : 1+i]
		}
	}
	first, _, _ := strings.Cut(line, " ")
	return first
}

// Detect names the agent a process is, or "".
func Detect(p proctree.Proc) string {
	n := base(p.Name)
	exe := strings.ToLower(p.Exe)
	// Claude Code's own installer runs a file named after the version
	// (.../claude/versions/2.1.353), and the Claude desktop app for macOS
	// carries Claude Code in an app bundle of its own.
	if s := strings.ReplaceAll(exe, `\`, "/"); strings.Contains(s, "/claude/versions/") || strings.Contains(s, "/claude/claude-code/") {
		return "claude-code"
	}
	for _, bad := range notAgentPaths {
		if strings.Contains(exe, bad) {
			return ""
		}
	}
	if a, ok := agentImages[n]; ok {
		return a
	}
	// Started through a link, or renamed: the name it was called by.
	if a, ok := agentImages[base(calledAs(p.Cmdline))]; ok {
		return a
	}
	if interpreters[n] {
		// Windows command lines use backslashes (node_modules\@openai\codex).
		line := strings.ToLower(strings.ReplaceAll(p.Cmdline, `\`, "/"))
		for _, m := range argMarks {
			if strings.Contains(line, m.mark) {
				return m.agent
			}
		}
	}
	return ""
}

// Event is one observation.
type Event struct {
	Kind    string // agent_start | agent_end | exec | exit
	Agent   string
	Session string // stable for one agent process: "os-<agent>-<pid>-<start>"
	CWD     string // the agent's working folder, when readable
	Proc    proctree.Proc
	Code    int
}

// Watcher runs the scan loop.
type Watcher struct {
	Scan   time.Duration // default 500 ms
	Sample time.Duration // default 50 ms
	Emit   func(Event)
	// Ignore skips agents that something else already follows (e.g. an
	// `agentv run` ancestor); chain is p's ancestors, nearest first.
	// May be nil.
	Ignore func(p proctree.Proc, chain []proctree.Proc) bool

	mu      sync.Mutex
	agents  map[uint32]context.CancelFunc
	active  map[uint32]Event  // agent_start event per followed agent
	checked map[uint32]string // PID -> name when classified (cleared when gone)
}

// Run blocks until ctx is done.
func (w *Watcher) Run(ctx context.Context) {
	if w.Scan <= 0 {
		w.Scan = 500 * time.Millisecond
	}
	if w.Sample <= 0 {
		w.Sample = 50 * time.Millisecond
	}
	w.mu.Lock()
	w.agents = map[uint32]context.CancelFunc{}
	w.active = map[uint32]Event{}
	w.mu.Unlock()
	w.checked = map[uint32]string{}
	t := time.NewTicker(w.Scan)
	defer t.Stop()
	for {
		w.scan(ctx)
		select {
		case <-ctx.Done():
			w.mu.Lock()
			for _, c := range w.agents {
				c()
			}
			w.mu.Unlock()
			return
		case <-t.C:
		}
	}
}

func (w *Watcher) scan(ctx context.Context) {
	ps, err := proctree.List()
	if err != nil {
		return
	}
	byPID := make(map[uint32]proctree.Proc, len(ps))
	for _, p := range ps {
		byPID[p.PID] = p
	}
	for pid := range w.checked {
		if _, ok := byPID[pid]; !ok {
			delete(w.checked, pid)
		}
	}
	for _, p := range ps {
		// On Linux and macOS a shell becomes the agent (exec) and keeps its
		// PID, so a new name is classified again.
		if n, ok := w.checked[p.PID]; ok && n == p.Name {
			continue
		}
		w.checked[p.PID] = p.Name
		n := base(p.Name)
		if _, ok := agentImages[n]; !ok && !interpreters[n] && !versionName.MatchString(n) {
			continue
		}
		w.mu.Lock()
		_, following := w.agents[p.PID]
		w.mu.Unlock()
		if following {
			continue
		}
		d := proctree.Describe(p)
		agent := Detect(d)
		if agent == "" {
			continue
		}
		chain := ancestors(p, byPID)
		if (w.Ignore != nil && w.Ignore(d, chain)) || w.underAgent(chain) {
			continue
		}
		w.follow(ctx, agent, d)
	}
}

// maxAncestors bounds the walk up the process tree.
const maxAncestors = 32

// younger reports that par cannot have started p: p's real parent is gone
// and its PID went to a newer process.
func younger(par, p proctree.Proc) bool { return par.Born != 0 && p.Born != 0 && par.Born > p.Born }

func ancestors(p proctree.Proc, by map[uint32]proctree.Proc) []proctree.Proc {
	var out []proctree.Proc
	seen := map[uint32]bool{p.PID: true}
	for cur := p; len(out) < maxAncestors; {
		par, ok := by[cur.PPID]
		if !ok || seen[par.PID] || par.PID == 0 || younger(par, cur) {
			break
		}
		seen[par.PID] = true
		out = append(out, par)
		cur = par
	}
	return out
}

// An agent started by another followed agent is part of that tree.
func (w *Watcher) underAgent(chain []proctree.Proc) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, a := range chain {
		if _, ok := w.agents[a.PID]; ok {
			return true
		}
	}
	return false
}

func (w *Watcher) follow(parent context.Context, agent string, root proctree.Proc) {
	ctx, cancel := context.WithCancel(parent)
	w.mu.Lock()
	w.agents[root.PID] = cancel
	w.mu.Unlock()
	ev := Event{Agent: agent, Session: "os-" + agent + "-" + itoa(root.PID) + "-" + time.Now().UTC().Format("150405"), CWD: proctree.Cwd(root.PID)}
	emit := func(kind string, p proctree.Proc, code int) {
		if w.Emit != nil {
			e := ev
			e.Kind, e.Proc, e.Code = kind, p, code
			w.Emit(e)
		}
	}
	start := ev
	start.Kind, start.Proc = "agent_start", root
	w.mu.Lock()
	w.active[root.PID] = start
	w.mu.Unlock()
	emit("agent_start", root, 0)
	done := make(chan struct{})
	args := map[uint32]string{} // pid -> arguments (tracker goroutine only)
	tr := &proctree.Tracker{Root: root.PID, Interval: w.Sample,
		OnStart: func(p proctree.Proc) {
			a := ArgsOf(p.Cmdline)
			args[p.PID] = a
			// Launcher shims (Git for Windows' bin\bash.exe) start the real
			// program with the same arguments: one action, one event.
			if pa, ok := args[p.PPID]; ok && a != "" && pa == a {
				return
			}
			if !Noisy(p.Name) && !appHelper(p) {
				emit("exec", p, 0)
			}
		},
		OnExit: func(x proctree.Exit) {
			delete(args, x.PID)
			if !Noisy(x.Name) && !appHelper(x.Proc) && x.CodeKnow && x.Code != 0 {
				emit("exit", x.Proc, x.Code)
			}
		}}
	go func() { tr.Run(ctx); close(done) }()
	go func() {
		// The root's own end: poll the process list (no handle needed).
		t := time.NewTicker(w.Scan)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
			case <-t.C:
				if proctree.Alive(root.PID) {
					continue
				}
			}
			cancel()
			<-done
			w.mu.Lock()
			delete(w.agents, root.PID)
			delete(w.active, root.PID)
			w.mu.Unlock()
			emit("agent_end", root, 0)
			return
		}
	}()
}

func itoa(n uint32) string {
	if n == 0 {
		return "0"
	}
	var b [10]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// ArgsOf returns a command line without its program (first word, quoted
// or not).
func ArgsOf(line string) string {
	line = strings.TrimSpace(line)
	if strings.HasPrefix(line, `"`) {
		if i := strings.IndexByte(line[1:], '"'); i >= 0 {
			return strings.TrimSpace(line[i+2:])
		}
		return ""
	}
	if i := strings.IndexAny(line, " \t"); i >= 0 {
		return strings.TrimSpace(line[i:])
	}
	return ""
}

// Active returns the agents being followed now (their agent_start events).
func (w *Watcher) Active() []Event {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]Event, 0, len(w.active))
	for _, e := range w.active {
		out = append(out, e)
	}
	return out
}
