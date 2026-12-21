package daemon

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/agentv-dev/agentv-shield/adapters/agentwatch"
	"github.com/agentv-dev/agentv-shield/adapters/fswatch"
	"github.com/agentv-dev/agentv-shield/daemon/gitinfo"
	"github.com/agentv-dev/agentv-shield/daemon/pipeline"
	"github.com/agentv-dev/agentv-shield/event"
	"github.com/agentv-dev/agentv-shield/internal/proctree"
)

// startProcessWatch records what CLI agents started outside AgentV Shield
// do: each agent becomes a session, each process it starts an exec event.
func startProcessWatch(ctx context.Context, pl *pipeline.Pipeline, dataDir string) {
	w := &agentwatch.Watcher{
		Ignore: func(_ proctree.Proc, chain []proctree.Proc) bool {
			// `agentv run` already follows its agent.
			for _, a := range chain {
				n := strings.ToLower(strings.TrimSuffix(a.Name, ".exe"))
				if n == "agentv" || n == "agentvd" {
					return true
				}
			}
			return false
		},
		Emit: func(e agentwatch.Event) { go recordWatch(pl, e) },
	}
	slog.Info("process watch on: following CLI agents started outside AgentV Shield")
	go w.Run(ctx)

	home, err := os.UserHomeDir()
	if err != nil {
		return
	}
	fw := &fswatch.Watcher{Targets: fswatch.DefaultTargets(home, dataDir), Ignore: ownFile,
		OnChange: func(c fswatch.Change) { recordFileChange(pl, w.Active(), c) }}
	go func() {
		if err := fw.Run(ctx); err != nil {
			slog.Warn("file watch disabled", "err", err)
		}
	}()
}

// ownFile drops AgentV Shield's own writes in its data folder (database,
// logs, settings it writes itself). Removing or renaming them is kept.
func ownFile(p string) bool {
	b := strings.ToLower(filepath.Base(p))
	for _, suf := range []string{".db", ".db-wal", ".db-shm", ".db-journal", ".log", ".tmp"} {
		if strings.HasSuffix(b, suf) {
			return true
		}
	}
	return strings.Contains(strings.ToLower(filepath.ToSlash(p)), "/logs/")
}

// recordFileChange records a change to a watched place while an agent runs.
// Notifications do not say which process made the change, so it is
// attributed to the running agent (the most recent one when several run)
// and marked as inferred.
func recordFileChange(pl *pipeline.Pipeline, active []agentwatch.Event, c fswatch.Change) {
	if len(active) == 0 {
		return // no agent running: the change is the user's
	}
	if c.Kind == "agentv" && c.Op != "remove" && c.Op != "rename" {
		return // the daemon and CLI write settings here themselves
	}
	sort.Slice(active, func(i, j int) bool { return active[i].Session > active[j].Session })
	a := active[0]
	names := make([]string, len(active))
	for i, e := range active {
		names[i] = e.Agent
	}
	action := event.FileWrite
	gi := gitinfo.Lookup(a.CWD)
	pl.Process(pipeline.Capture{
		Layer: event.LayerFS, Agent: event.Agent{Name: a.Agent, DetectedBy: "file-watch"}, SessionID: a.Session,
		CWD: a.CWD, Workspace: gi.Root, GitBranch: gi.Branch, Action: action, Tool: "file-watch", Target: c.Path, Path: c.Path, Phase: "pre", // judged like a write; never held (asynchronous)
		Details: map[string]any{"file_path": c.Path, "op": c.Op, "watched": c.Kind,
			"attribution": "inferred: changed while this agent was running", "agents_running": names},
	})
}

func recordWatch(pl *pipeline.Pipeline, e agentwatch.Event) {
	gi := gitinfo.Lookup(e.CWD)
	line := e.Proc.Cmdline
	if line == "" {
		line = e.Proc.Name
	}
	if len(line) > 4096 {
		line = line[:4096] + "…"
	}
	c := pipeline.Capture{
		Layer: event.LayerProcess, Agent: event.Agent{Name: e.Agent, DetectedBy: "process-watch"}, SessionID: e.Session,
		CWD: e.CWD, Workspace: gi.Root, GitBranch: gi.Branch, Tool: e.Proc.Name,
		CorrelationKey: fmt.Sprintf("%s:%d", e.Session, e.Proc.PID),
		Details:        map[string]any{"pid": e.Proc.PID, "ppid": e.Proc.PPID, "observed": "process-watch"},
	}
	switch e.Kind {
	case "agent_start":
		c.Action, c.Phase, c.Target = event.SessionStart, "meta", fmt.Sprintf("%s started outside AgentV Shield (pid %d)", e.Agent, e.Proc.PID)
		c.Details["exe"] = e.Proc.Exe
	case "agent_end":
		c.Action, c.Phase, c.Target = event.SessionEnd, "meta", fmt.Sprintf("%s ended (pid %d)", e.Agent, e.Proc.PID)
	case "exec":
		if pl.CoveredByHook(line) {
			return // the agent's own hooks reported (and judged) it
		}
		c.Action, c.Phase, c.Target, c.Raw, c.Shell = event.Exec, "pre", line, line, shellFor(e.Proc.Name)
		c.Details["exe"], c.Details["command"] = e.Proc.Exe, line
	case "exit":
		c.Action, c.Phase, c.Target = event.Exec, "post", fmt.Sprintf("exited %d: %s", e.Code, line)
		c.Details["exit_code"] = e.Code
	default:
		return
	}
	pl.Process(c)
}

func shellFor(name string) string {
	n := strings.ToLower(strings.TrimSuffix(name, ".exe"))
	if n == "powershell" || n == "pwsh" {
		return "powershell"
	}
	return "bash"
}
