package pipeline

import (
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/agentv-dev/agentv-shield/event"
	"github.com/agentv-dev/agentv-shield/internal/safepath"
	"github.com/agentv-dev/agentv-shield/rules/cmdparse"
	"github.com/agentv-dev/agentv-shield/rules/engine"
)

const (
	maxScript  = 64 << 10 // larger scripts are not read
	maxScripts = 8        // files read for one command
	maxFound   = 20       // different scheduling commands judged for one command
	// Only what outlives the command is looked for in scripts: judging every
	// line of every build script would drown the user in warnings.
	scriptRules = "persistence."
)

// schedulers are the commands worth judging in a script. It only saves work:
// the rules decide. A long script has thousands of commands, and evaluating
// them all would slow down the agent's next action.
var schedulers = map[string]bool{"schtasks": true, "register-scheduledtask": true, "set-scheduledtask": true, "register-scheduledjob": true,
	"new-service": true, "sc": true, "reg": true, "crontab": true, "at": true, "batch": true, "systemd-run": true, "launchctl": true}

// scriptSlots bounds the scripts read at the same time; beyond that they
// are skipped rather than queued.
var scriptSlots = make(chan struct{}, 4)

type scriptText struct{ path, text, shell string }

// checkScripts looks inside the scripts a command runs, beside the command:
// opening a new file can take tens of milliseconds while a virus scanner
// reads it, and this only ever warns.
func (p *Pipeline) checkScripts(c Capture, parent, raw string, cmds []cmdparse.Command, eng *engine.Engine) {
	files := cmdparse.Scripts(cmds, c.Shell)
	if len(files) == 0 && c.Shell != "powershell" {
		return
	}
	select {
	case scriptSlots <- struct{}{}:
	default:
		return
	}
	go func() {
		defer func() { <-scriptSlots }()
		p.judgeScripts(c, parent, readScripts(c, raw, files, p.env.Home), eng)
	}()
}

// readScripts reads files. A PowerShell command counts as a script itself:
// the normal parser does not look inside blocks and assignments.
func readScripts(c Capture, raw string, files []cmdparse.Script, home string) []scriptText {
	var out []scriptText
	if c.Shell == "powershell" {
		out = append(out, scriptText{text: raw, shell: "powershell"})
	}
	for _, s := range files {
		if len(out) >= maxScripts {
			break
		}
		p := localPath(s.Path, home)
		if !filepath.IsAbs(p) {
			d := localPath(s.Dir, home)
			if !filepath.IsAbs(d) {
				d = filepath.Join(c.CWD, d)
			}
			if !filepath.IsAbs(d) {
				continue
			}
			p = filepath.Join(d, p)
		}
		b, err := safepath.ReadSmall(p, maxScript)
		if err != nil || strings.IndexByte(string(b), 0) >= 0 {
			continue // missing, too large, on a network share, or a program
		}
		out = append(out, scriptText{s.Path, string(b), s.Shell})
	}
	return out
}

var msysDrive = regexp.MustCompile(`^/([a-zA-Z])(/|$)`)

func localPath(p, home string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		p = home + p[1:]
	}
	if runtime.GOOS == "windows" {
		p = msysDrive.ReplaceAllString(p, "$1:/") // Git Bash: /c/work
	}
	return filepath.FromSlash(p)
}

// judgeScripts records each command inside the scripts that sets something
// to run later.
func (p *Pipeline) judgeScripts(c Capture, parent string, scripts []scriptText, eng *engine.Engine) {
	hit := func(cmd cmdparse.Command) bool {
		hits, _ := eng.Eval(&engine.Input{Action: event.Exec, Tool: c.Tool, CWD: c.CWD, Workspace: c.Workspace, Cmds: []cmdparse.Command{cmd},
			Phase: "pre", Session: p.session(c.SessionID, c.Workspace)})
		return hasPrefix(hits, scriptRules)
	}
	seen := map[string]bool{}
	for _, s := range scripts {
		for _, cmd := range cmdparse.ParseScript(s.text, s.shell) {
			if !schedulers[cmd.Name] {
				continue
			}
			line := strings.TrimSpace(cmd.Name + " " + strings.Join(cmd.Args, " "))
			if seen[line] || len(seen) >= maxFound {
				continue
			}
			seen[line] = true
			if !hit(cmd) {
				continue
			}
			f := Capture{Layer: c.Layer, Agent: c.Agent, SessionID: c.SessionID, Model: c.Model, CWD: c.CWD, Workspace: c.Workspace, GitBranch: c.GitBranch,
				Action: event.Exec, Tool: c.Tool, Target: line, Cmds: []cmdparse.Command{cmd}, Phase: "pre",
				RulePrefix: scriptRules, RecordOnlyIfHit: true, Details: map[string]any{"followup_of": parent}}
			if s.path != "" {
				f.Target += " (inside " + s.path + ")"
				f.Details["script"] = s.path
			}
			p.Process(f)
		}
	}
}
