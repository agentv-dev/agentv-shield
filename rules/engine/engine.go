// Package engine loads declarative YAML rules and evaluates them against
// normalised inputs. Conditions are CEL expressions, compiled once at load
// time, sandboxed (no I/O, no loops beyond macros) and cost-limited.
package engine

import (
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/common/types/traits"
	"cel.dev/cel-go/ext"
	"github.com/agentv-dev/agentv-shield/event"
	"github.com/agentv-dev/agentv-shield/rules/cmdparse"
	"github.com/bmatcuk/doublestar/v4"
	"go.yaml.in/yaml/v3"
)

// Input is what rules see. All strings are already redacted.
type Input struct {
	Action    event.ActionType
	Tool      string
	Target    string
	Path      string // normalised absolute path for file actions
	Raw       string // raw command line for exec
	CWD       string
	Workspace string
	GitBranch string
	Cmds      []cmdparse.Command
	Details   map[string]any
	Secrets   []string // detector ids found in the payload
	// Phase is "pre" (an action about to happen: the default) or "post"
	// (content an action returned, e.g. a fetched page or an MCP result).
	Phase string
	// Session is per-session state kept by the pipeline (e.g. tainted by
	// a likely prompt injection earlier in the session).
	Session map[string]any
}

// Env holds per-process constants rules may reference.
type Env struct {
	Home      string
	Tmp       string
	OS        string
	ShieldDir string
	// ProdPatterns are org-defined regular expressions naming production
	// (kube contexts, cloud profiles, database hosts); see prod().
	ProdPatterns []string
}

// Rule is the YAML shape of a rule file.
type Rule struct {
	ID          string   `yaml:"id"`
	Description string   `yaml:"description"`
	Severity    string   `yaml:"severity"`
	Mode        string   `yaml:"mode"`
	Actions     []string `yaml:"actions"`
	When        string   `yaml:"when"`
	Exceptions  []string `yaml:"exceptions"`
	Explain     string   `yaml:"explain"`
	// Phase: "pre" (default) evaluates actions; "post" evaluates content
	// returned by an action (fetched pages, file contents, MCP results).
	Phase string `yaml:"phase"`
	Scope struct {
		Workspaces []string `yaml:"workspaces"`
	} `yaml:"scope"`
	Tests struct {
		TP []map[string]any `yaml:"tp"`
		FP []map[string]any `yaml:"fp"`
	} `yaml:"tests"`
}

type compiled struct {
	Rule
	actions    map[string]bool
	when       *condition
	exceptions []*condition
}

// condition is a compiled expression. Very long commands can exceed the
// normal cost limit; then the expression runs again with a higher one, so
// that padding a command does not switch a rule off.
type condition struct {
	prg  cel.Program
	once sync.Once
	long cel.Program
	mk   func() (cel.Program, error)
}

type Engine struct {
	env   Env
	rules []*compiled
}

var idRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_.\-]{2,80}$`)

const (
	costLimit     = 100_000
	costLimitLong = 100 * costLimit // still well under a second per rule
)

// Load compiles every *.yaml rule in fsys. modeOverrides maps rule id to
// "watch" | "enforce" | "off".
func Load(fsys fs.FS, env Env, modeOverrides map[string]string) (*Engine, error) {
	celEnv, err := newCELEnv(env)
	if err != nil {
		return nil, err
	}
	e := &Engine{env: env}
	seen := map[string]bool{}
	files, err := fs.Glob(fsys, "*.yaml")
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	for _, f := range files {
		b, err := fs.ReadFile(fsys, f)
		if err != nil {
			return nil, err
		}
		if len(b) > 256<<10 {
			return nil, fmt.Errorf("%s: rule file too large", f)
		}
		dec := yaml.NewDecoder(strings.NewReader(string(b)))
		dec.KnownFields(true)
		for {
			var r Rule
			if err := dec.Decode(&r); err != nil {
				if err.Error() == "EOF" {
					break
				}
				return nil, fmt.Errorf("%s: %w", f, err)
			}
			if r.ID == "" {
				continue
			}
			c, err := compile(celEnv, r)
			if err != nil {
				return nil, fmt.Errorf("%s: rule %s: %w", f, r.ID, err)
			}
			if seen[r.ID] {
				return nil, fmt.Errorf("%s: duplicate rule id %s", f, r.ID)
			}
			seen[r.ID] = true
			if m, ok := modeOverrides[r.ID]; ok {
				c.Mode = m
			}
			if c.Mode == "off" {
				continue
			}
			e.rules = append(e.rules, c)
		}
	}
	return e, nil
}

func compile(env *cel.Env, r Rule) (*compiled, error) {
	if !idRe.MatchString(r.ID) {
		return nil, fmt.Errorf("invalid id")
	}
	switch r.Severity {
	case "log", "warn", "pause":
	default:
		return nil, fmt.Errorf("invalid severity %q", r.Severity)
	}
	switch r.Phase {
	case "", "pre", "post":
	default:
		return nil, fmt.Errorf("invalid phase %q", r.Phase)
	}
	switch r.Mode {
	case "", "watch":
		r.Mode = "watch"
	case "enforce", "off":
	default:
		return nil, fmt.Errorf("invalid mode %q", r.Mode)
	}
	c := &compiled{Rule: r, actions: map[string]bool{}}
	for _, a := range r.Actions {
		c.actions[a] = true
	}
	p, err := program(env, r.When)
	if err != nil {
		return nil, fmt.Errorf("when: %w", err)
	}
	c.when = p
	for i, x := range r.Exceptions {
		p, err := program(env, x)
		if err != nil {
			return nil, fmt.Errorf("exception %d: %w", i, err)
		}
		c.exceptions = append(c.exceptions, p)
	}
	return c, nil
}

func program(env *cel.Env, expr string) (*condition, error) {
	if strings.TrimSpace(expr) == "" {
		expr = "true"
	}
	ast, iss := env.Compile(expr)
	if iss.Err() != nil {
		return nil, iss.Err()
	}
	if ast.OutputType() != cel.BoolType {
		return nil, fmt.Errorf("expression must return bool, got %s", ast.OutputType())
	}
	// OptOptimize precompiles constant regular expressions (matches()) once
	// instead of on every evaluation.
	mk := func(limit uint64) (cel.Program, error) {
		return env.Program(ast, cel.EvalOptions(cel.OptOptimize), cel.CostLimit(limit), cel.InterruptCheckFrequency(100))
	}
	p, err := mk(costLimit)
	if err != nil {
		return nil, err
	}
	return &condition{prg: p, mk: func() (cel.Program, error) { return mk(costLimitLong) }}, nil
}

// Rules returns the loaded rules (for listing and fixture tests).
func (e *Engine) Rules() []Rule {
	out := make([]Rule, len(e.rules))
	for i, r := range e.rules {
		out[i] = r.Rule
	}
	return out
}

// Eval returns the rules that match in. Evaluation errors are treated as
// "no match" (fail-open) and reported in the second return value.
func (e *Engine) Eval(in *Input) ([]event.RuleHit, []error) {
	var act map[string]any
	var hits []event.RuleHit
	var errs []error
	for _, r := range e.rules {
		if len(r.actions) > 0 && !r.actions[string(in.Action)] {
			continue
		}
		if (r.Phase == "post") != (in.Phase == "post") {
			continue
		}
		if len(r.Scope.Workspaces) > 0 && !globAny(e.env, in.Workspace, r.Scope.Workspaces) {
			continue
		}
		if act == nil {
			act = e.activation(in)
		}
		ok, err := evalBool(r.when, act)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", r.ID, err))
			continue
		}
		if !ok {
			continue
		}
		excepted := false
		for _, x := range r.exceptions {
			if v, _ := evalBool(x, act); v {
				excepted = true
				break
			}
		}
		if excepted {
			continue
		}
		hits = append(hits, event.RuleHit{ID: r.ID, Severity: event.Severity(r.Severity), Mode: r.Mode, Explain: expand(r.Explain, in, r.Description)})
	}
	return hits, errs
}

func evalBool(c *condition, act map[string]any) (bool, error) {
	v, _, err := c.prg.Eval(act)
	if err != nil && strings.Contains(err.Error(), "cost limit exceeded") {
		c.once.Do(func() { c.long, _ = c.mk() })
		if c.long != nil {
			v, _, err = c.long.Eval(act)
		}
	}
	if err != nil {
		return false, err
	}
	b, ok := v.Value().(bool)
	return ok && b, nil
}

func (e *Engine) activation(in *Input) map[string]any {
	cmds := make([]map[string]any, 0, len(in.Cmds))
	for _, c := range in.Cmds {
		cmds = append(cmds, map[string]any{
			"name":       c.Name,
			"args":       nonNil(c.Args),
			"paths":      ResolvePaths(c, in.CWD, e.env),
			"writes":     WritePaths(c, in.CWD, e.env),
			"run_by":     c.RunBy,
			"piped_to":   c.PipedTo,
			"piped_from": c.PipedFrom,
			"sudo":       c.Sudo,
		})
	}
	details := in.Details
	if details == nil {
		details = map[string]any{}
	}
	session := in.Session
	if session == nil {
		session = map[string]any{"tainted": false}
	}
	return map[string]any{
		"action":     string(in.Action),
		"tool":       in.Tool,
		"target":     in.Target,
		"path":       in.Path,
		"raw":        in.Raw,
		"cwd":        NormPath(in.CWD, e.env),
		"workspace":  NormPath(in.Workspace, e.env),
		"git_branch": in.GitBranch,
		"home":       NormPath(e.env.Home, e.env),
		"tmp":        NormPath(e.env.Tmp, e.env),
		"os":         e.env.OS,
		"shield_dir": NormPath(e.env.ShieldDir, e.env),
		"cmds":       cmds,
		"details":    details,
		"secrets":    nonNil(in.Secrets),
		"session":    session,
	}
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func expand(tmpl string, in *Input, fallback string) string {
	if tmpl == "" {
		return fallback
	}
	return strings.NewReplacer("{target}", truncate(in.Target, 160), "{path}", in.Path, "{tool}", in.Tool, "{workspace}", in.Workspace).Replace(tmpl)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "â€¦"
}

// ---- paths ----

// NormPath makes a path absolute-looking, forward-slashed, ~-expanded and,
// on Windows, lower-cased so comparisons are case-insensitive.
func NormPath(p string, env Env) string {
	if p == "" {
		return ""
	}
	p = strings.ReplaceAll(p, "\\", "/")
	home := strings.ReplaceAll(env.Home, "\\", "/")
	switch {
	case p == "~":
		p = home
	case strings.HasPrefix(p, "~/"):
		p = home + p[1:]
	case strings.HasPrefix(p, "$HOME/") || p == "$HOME":
		p = home + strings.TrimPrefix(p, "$HOME")
	case strings.HasPrefix(strings.ToLower(p), "$env:userprofile"):
		p = home + p[len("$env:userprofile"):]
	}
	// Git Bash style /c/Users -> c:/Users
	if env.OS == "windows" && len(p) >= 3 && p[0] == '/' && p[2] == '/' && isLetter(p[1]) {
		p = string(p[1]) + ":" + p[2:]
	}
	if len(p) > 1 {
		p = path.Clean(p)
	}
	if env.OS == "windows" {
		p = strings.ToLower(p)
	}
	return p
}

func isLetter(b byte) bool { return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') }

func isAbs(p string) bool {
	return strings.HasPrefix(p, "/") || (len(p) >= 2 && p[1] == ':') || strings.HasPrefix(p, "~") || strings.HasPrefix(p, "$HOME") || strings.HasPrefix(strings.ToLower(p), "$env:userprofile")
}

// slashOptions are Windows commands whose options start with a slash:
// in `rd /s /q dist`, /s and /q are not paths.
var slashOptions = map[string]bool{"rd": true, "rmdir": true, "del": true, "erase": true, "copy": true, "xcopy": true, "move": true, "robocopy": true, "dir": true, "attrib": true, "icacls": true, "takeown": true, "type": true}

var slashOption = regexp.MustCompile(`^(//?[a-zA-Z?]{1,2}(:[^/\\]*)?)+$`)

// ResolvePaths returns the command's non-flag arguments as normalised
// absolute paths (relative ones resolved against the folder it runs in).
func ResolvePaths(c cmdparse.Command, cwd string, env Env) []string {
	var args []string
	for _, a := range c.Args {
		if slashOptions[c.Name] && slashOption.MatchString(a) {
			continue
		}
		args = append(args, a)
	}
	return resolve(append(args, c.Inputs...), workDir(c, cwd), env)
}

// workDir is the folder c runs in: cwd, unless a cd came before it.
func workDir(c cmdparse.Command, cwd string) string {
	if c.Dir == "" || isAbs(c.Dir) {
		if c.Dir != "" {
			return c.Dir
		}
		return cwd
	}
	return strings.ReplaceAll(cwd, "\\", "/") + "/" + c.Dir
}

// WritePaths returns the files a command creates or changes, as far as its
// words tell: output redirection, tee, cp, mv, sed -i, Set-Content...
func WritePaths(c cmdparse.Command, cwd string, env Env) []string {
	files := append([]string{}, c.Outputs...)
	pos := positional(c.Args)
	flag := func(names ...string) (string, bool) {
		for i, a := range c.Args {
			for _, n := range names {
				if strings.EqualFold(a, n) && i+1 < len(c.Args) {
					return c.Args[i+1], true
				}
			}
		}
		return "", false
	}
	switch c.Name {
	case "tee", "tee-object", "truncate", "touch", "new-item", "ni":
		files = append(files, pos...)
	case "cp", "mv", "install", "ln", "rsync", "copy", "move", "copy-item", "cpi", "move-item", "mi":
		dst, ok := flag("-t", "--target-directory", "-destination")
		if !ok && len(pos) > 1 {
			dst, pos = pos[len(pos)-1], pos[:len(pos)-1]
		}
		if dst != "" {
			files = append(files, dst)
			for _, src := range pos { // cp x/settings.json ~/.claude
				files = append(files, dst+"/"+path.Base(strings.ReplaceAll(src, "\\", "/")))
			}
		}
	case "sed", "gsed", "perl":
		for _, a := range c.Args {
			if a == "--in-place" || strings.HasPrefix(a, "--in-place=") || (strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.Contains(a, "i")) {
				files = append(files, pos...)
				break
			}
		}
	case "dd":
		for _, a := range c.Args {
			if f, ok := strings.CutPrefix(a, "of="); ok {
				files = append(files, f)
			}
		}
	case "set-content", "add-content", "out-file", "clear-content", "sc", "ac", "clc":
		if f, ok := flag("-path", "-literalpath", "-filepath"); ok {
			files = append(files, f)
		} else if len(pos) > 0 {
			files = append(files, pos[0])
		}
	case "curl", "wget", "iwr", "irm", "invoke-webrequest", "invoke-restmethod":
		if f, ok := flag("-o", "--output", "--output-document", "-outfile"); ok {
			files = append(files, f)
		}
	}
	return resolve(files, workDir(c, cwd), env)
}

// resolve makes file names absolute and normalised; flags and URLs are skipped.
func resolve(names []string, cwd string, env Env) []string {
	out := []string{}
	for _, a := range names {
		if a == "" || strings.HasPrefix(a, "-") || strings.Contains(a, "://") {
			continue
		}
		// curl-style @file and key=@file
		if i := strings.Index(a, "@"); i >= 0 && (i == 0 || a[i-1] == '=') {
			a = a[i+1:]
		}
		if !isAbs(a) && cwd != "" {
			a = strings.ReplaceAll(cwd, "\\", "/") + "/" + a
		}
		out = append(out, NormPath(a, env))
	}
	return out
}

func within(p, dir string) bool {
	if p == "" || dir == "" {
		return false
	}
	if p == dir {
		return true
	}
	if !strings.HasSuffix(dir, "/") {
		dir += "/"
	}
	return strings.HasPrefix(p, dir)
}

func globMatch(env Env, p, pattern string) bool {
	if p == "" {
		return false
	}
	pat := NormPath(pattern, env)
	if env.OS == "windows" {
		pat = strings.ToLower(pat)
	}
	if !strings.Contains(pat, "/") {
		// bare pattern: match the basename
		ok, _ := doublestar.Match(pat, path.Base(p))
		return ok
	}
	if strings.HasSuffix(pat, "/**") && !strings.ContainsAny(strings.TrimSuffix(pat, "/**"), "*?[{") {
		return within(p, strings.TrimSuffix(pat, "/**"))
	}
	ok, _ := doublestar.Match(pat, p)
	return ok
}

func globAny(env Env, p string, pats []string) bool {
	p = NormPath(p, env)
	for _, x := range pats {
		if globMatch(env, p, x) {
			return true
		}
	}
	return false
}

// shortFlags concatenates the letters of short-option clusters (-rf, -R).
// Long PowerShell-style options (-Force) are excluded on purpose.
func shortFlags(args []string) string {
	var b strings.Builder
	for _, a := range args {
		if len(a) < 2 || len(a) > 5 || a[0] != '-' || a[1] == '-' {
			continue
		}
		ok := true
		for i := 1; i < len(a); i++ {
			if !isLetter(a[i]) {
				ok = false
				break
			}
		}
		if ok {
			b.WriteString(a[1:])
		}
	}
	return b.String()
}

func positional(args []string) []string {
	out := []string{}
	for _, a := range args {
		if a != "" && !strings.HasPrefix(a, "-") {
			out = append(out, a)
		}
	}
	return out
}

// ---- CEL environment ----

func toStrings(v ref.Val) []string {
	l, ok := v.(traits.Lister)
	if !ok {
		return nil
	}
	n := int(l.Size().(types.Int))
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		if s, ok := l.Get(types.Int(i)).Value().(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// DefaultProdPatterns name production unless the org configures its own.
var DefaultProdPatterns = []string{`(^|[^a-z0-9])(prod|production|prd|live)([^a-z0-9]|$)`}

func newCELEnv(env Env) (*cel.Env, error) {
	if env.OS == "" {
		env.OS = runtime.GOOS
	}
	pats := env.ProdPatterns
	if len(pats) == 0 {
		pats = DefaultProdPatterns
	}
	prodRe, err := regexp.Compile("(?i)(" + strings.Join(pats, ")|(") + ")")
	if err != nil {
		return nil, fmt.Errorf("prod patterns: %w", err)
	}
	str, dyn, listStr := cel.StringType, cel.DynType, cel.ListType(cel.StringType)
	return cel.NewEnv(
		ext.Strings(),
		cel.Variable("action", str),
		cel.Variable("tool", str),
		cel.Variable("target", str),
		cel.Variable("path", str),
		cel.Variable("raw", str),
		cel.Variable("cwd", str),
		cel.Variable("workspace", str),
		cel.Variable("git_branch", str),
		cel.Variable("home", str),
		cel.Variable("tmp", str),
		cel.Variable("os", str),
		cel.Variable("shield_dir", str),
		cel.Variable("cmds", cel.ListType(cel.MapType(str, dyn))),
		cel.Variable("details", cel.MapType(str, dyn)),
		cel.Variable("secrets", listStr),
		cel.Variable("session", cel.MapType(str, dyn)),
		cel.Function("prod",
			cel.Overload("prod_string", []*cel.Type{str}, cel.BoolType,
				cel.UnaryBinding(func(a ref.Val) ref.Val { return types.Bool(prodRe.MatchString(a.Value().(string))) }))),
		cel.Function("glob",
			cel.Overload("glob_string_string", []*cel.Type{str, str}, cel.BoolType,
				cel.BinaryBinding(func(a, b ref.Val) ref.Val {
					return types.Bool(globMatch(env, NormPath(a.Value().(string), env), b.Value().(string)))
				})),
			cel.Overload("glob_string_list", []*cel.Type{str, listStr}, cel.BoolType,
				cel.BinaryBinding(func(a, b ref.Val) ref.Val {
					return types.Bool(globAny(env, a.Value().(string), toStrings(b)))
				}))),
		cel.Function("within",
			cel.Overload("within_string_string", []*cel.Type{str, str}, cel.BoolType,
				cel.BinaryBinding(func(a, b ref.Val) ref.Val {
					return types.Bool(within(NormPath(a.Value().(string), env), NormPath(b.Value().(string), env)))
				}))),
		cel.Function("shortflags",
			cel.Overload("shortflags_dyn", []*cel.Type{dyn}, str,
				cel.UnaryBinding(func(a ref.Val) ref.Val { return types.String(shortFlags(toStrings(a))) }))),
		cel.Function("positional",
			cel.Overload("positional_dyn", []*cel.Type{dyn}, listStr,
				cel.UnaryBinding(func(a ref.Val) ref.Val {
					return types.NewStringList(types.DefaultTypeAdapter, positional(toStrings(a)))
				}))),
		cel.Function("lower_all",
			cel.Overload("lower_all_dyn", []*cel.Type{dyn}, listStr,
				cel.UnaryBinding(func(a ref.Val) ref.Val {
					s := toStrings(a)
					for i := range s {
						s[i] = strings.ToLower(s[i])
					}
					return types.NewStringList(types.DefaultTypeAdapter, s)
				}))),
	)
}
