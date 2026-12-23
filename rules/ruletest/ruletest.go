// Package ruletest runs the true-positive / false-positive fixtures embedded
// in each rule through the real adapter + pipeline, so a fixture exercises
// exactly what a live Claude Code hook would.
package ruletest

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"strings"

	"github.com/agentv-dev/agentv-shield/adapters/claudecode"
	"github.com/agentv-dev/agentv-shield/daemon/pipeline"
	"github.com/agentv-dev/agentv-shield/event"
	"github.com/agentv-dev/agentv-shield/rules/engine"
	"github.com/agentv-dev/agentv-shield/rules/inject"
)

// FixtureEnv is the fixed environment fixtures are written against.
var FixtureEnv = engine.Env{Home: "/home/dev", Tmp: "/tmp", OS: "linux", ShieldDir: "/home/dev/.local/share/agentv"}

const defaultCWD = "/work/app"

type Failure struct {
	Rule, Kind, Fixture, Got string
}

func (f Failure) String() string {
	return fmt.Sprintf("%s [%s] %s -> %s", f.Rule, f.Kind, f.Fixture, f.Got)
}

// Result summarises a fixture run.
type Result struct {
	Rules, TP, FP int
	Failures      []Failure
}

// Run loads rules from fsys and evaluates every fixture.
func Run(fsys fs.FS) (Result, error) {
	eng, err := engine.Load(fsys, FixtureEnv, nil)
	if err != nil {
		return Result{}, err
	}
	pl := pipeline.New(eng, FixtureEnv, nil, nil, "test-device", "dev")
	var res Result
	for _, r := range eng.Rules() {
		res.Rules++
		for _, fx := range r.Tests.TP {
			res.TP++
			e0 := pl.EvalErrors()
			if hit, got := fires(pl, r.ID, fx); !hit {
				res.Failures = append(res.Failures, Failure{r.ID, "missed true positive", describe(fx), got})
			}
			if pl.EvalErrors() != e0 {
				res.Failures = append(res.Failures, Failure{r.ID, "rule evaluation error (see log)", describe(fx), ""})
			}
		}
		for _, fx := range r.Tests.FP {
			res.FP++
			e0 := pl.EvalErrors()
			if hit, got := fires(pl, r.ID, fx); hit {
				res.Failures = append(res.Failures, Failure{r.ID, "false positive", describe(fx), got})
			}
			if pl.EvalErrors() != e0 {
				res.Failures = append(res.Failures, Failure{r.ID, "rule evaluation error (see log)", describe(fx), ""})
			}
		}
	}
	return res, nil
}

// fixtureSession is the session id fixtures run in; `tainted: true`
// marks it as having read prompt-injection content.
const fixtureSession = "fixture-session"

// packageDefaults are the supply-checker fields of an unremarkable package.
var packageDefaults = map[string]any{
	"ecosystem": "npm", "version": "", "source": "registry", "manager": "npm", "executes": false, "status": "checked",
	"exists": true, "age_days": 3000.0, "version_age_days": 300.0, "weekly_downloads": int64(1000000),
	"install_scripts": false, "malicious": []any{}, "vulns": []any{}, "typosquat_of": "", "typosquat_distance": 0,
}

// Evaluate runs a single fixture and returns the rule hits. Fixtures are
// Claude-Code-shaped ({tool, input}) or, for network and MCP rules,
// capture-shaped ({action, target, details, phase, content}). Optional:
// details (merged into the event's), packages (supply-checker reports,
// unset fields from packageDefaults), response (a PostToolUse result,
// scanned for prompt injection), tainted (session read injected content).
func Evaluate(pl *pipeline.Pipeline, fx map[string]any) []event.RuleHit {
	pl.ClearTaints()
	if fx["tainted"] == true {
		pl.Taint(fixtureSession, "fixture", 8)
	}
	extra, _ := fx["details"].(map[string]any)
	merge := func(d map[string]any) map[string]any {
		if d == nil {
			d = map[string]any{}
		}
		for k, v := range extra {
			d[k] = normNum(v)
		}
		if pk, ok := fx["packages"].([]any); ok {
			var list []any
			for _, x := range pk {
				m := map[string]any{}
				for k, v := range packageDefaults {
					m[k] = v
				}
				if xm, ok := x.(map[string]any); ok {
					for k, v := range xm {
						m[k] = normNum(v)
					}
				}
				if f, ok := m["age_days"].(int64); ok {
					m["age_days"] = float64(f)
				}
				list = append(list, m)
			}
			d["packages"] = list
		}
		return d
	}
	scan := func(d map[string]any, text string) map[string]any {
		if r := inject.Scan(text); r.Score > 0 {
			d["injection"] = r.Map()
		}
		return d
	}
	if a, ok := fx["action"].(string); ok {
		target, _ := fx["target"].(string)
		phase, _ := fx["phase"].(string)
		if phase == "" {
			phase = "meta"
		}
		d := merge(nil)
		if text, ok := fx["content"].(string); ok {
			d = scan(d, text)
		}
		_, _, hits := pl.Process(pipeline.Capture{Layer: event.LayerProxy, Agent: event.Agent{Name: "fixture"}, SessionID: fixtureSession,
			Action: event.ActionType(a), Tool: str(fx["tool"]), Target: target, Details: d, Phase: phase})
		return hits
	}
	in := &claudecode.HookInput{HookEventName: "PreToolUse", CWD: defaultCWD}
	if s, ok := fx["tool"].(string); ok {
		in.ToolName = s
	}
	if m, ok := fx["input"].(map[string]any); ok {
		in.ToolInput = m
	}
	if s, ok := fx["cwd"].(string); ok {
		in.CWD = s
	}
	if s, ok := fx["event"].(string); ok {
		in.HookEventName = s
		in.Raw = fx
	}
	var respText string
	if r, ok := fx["response"].(string); ok {
		in.HookEventName = "PostToolUse"
		in.ToolResponse, _ = json.Marshal(map[string]any{"content": r})
		respText = claudecode.ResponseText(in)
	}
	n := claudecode.Normalize(in)
	n.Details = merge(n.Details)
	if respText != "" {
		n.Details = scan(n.Details, respText)
	}
	branch, _ := fx["git_branch"].(string)
	_, _, hits := pl.Process(pipeline.Capture{
		Layer: event.LayerHook, Agent: event.Agent{Name: "fixture"}, SessionID: fixtureSession, CWD: in.CWD, Workspace: in.CWD, GitBranch: branch,
		Action: n.Action, Tool: n.Tool, Target: n.Target, Path: n.Path, Raw: n.Raw, Shell: n.Shell, Details: n.Details, Phase: n.Phase,
	})
	return hits
}

// normNum turns YAML integers into int64 (what CEL compares with ints).
func normNum(v any) any {
	switch n := v.(type) {
	case int:
		return int64(n)
	case uint64:
		return int64(n)
	}
	return v
}

func fires(pl *pipeline.Pipeline, id string, fx map[string]any) (bool, string) {
	hits := Evaluate(pl, fx)
	var ids []string
	hit := false
	for _, h := range hits {
		ids = append(ids, h.ID)
		if h.ID == id {
			hit = true
		}
	}
	return hit, "hits=[" + strings.Join(ids, ",") + "]"
}

func describe(fx map[string]any) string {
	if a, ok := fx["action"]; ok {
		return fmt.Sprintf("%v %v %v", a, fx["target"], fx["details"])
	}
	return fmt.Sprintf("%v %v", fx["tool"], fx["input"])
}

func str(v any) string {
	s, _ := v.(string)
	return s
}
