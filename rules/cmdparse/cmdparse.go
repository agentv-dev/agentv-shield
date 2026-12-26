// Package cmdparse turns a shell command line into a flat list of simple
// commands with pipe relationships, so rules can reason about
// "curl ... | sh" or "rm -rf <path>" without regex guesswork.
//
// POSIX/bash input is parsed with mvdan.cc/sh. PowerShell and anything the
// parser rejects falls back to a conservative tokenizer. Wrappers such as
// sudo/env/nohup, nested `bash -c "..."`, here-documents fed to a shell and
// `find -exec` are unwrapped.
package cmdparse

import (
	"encoding/base64"
	"encoding/binary"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf16"

	"mvdan.cc/sh/v3/syntax"
)

// Command is one simple command.
type Command struct {
	Name      string   `json:"name"` // basename, lower-case, without .exe
	Args      []string `json:"args"`
	PipedTo   string   `json:"piped_to,omitempty"`   // name of the next command in a pipeline
	PipedFrom string   `json:"piped_from,omitempty"` // name of the previous command in a pipeline
	Sudo      bool     `json:"sudo,omitempty"`
	// Inputs are files read through input redirection (`wc -l < .env`) or
	// named by the command before it in the pipeline (`find ~ | xargs rm`).
	Inputs []string `json:"inputs,omitempty"`
	// Outputs are files written through output redirection (`echo x > f`).
	Outputs []string `json:"outputs,omitempty"`
	// RunBy names the interpreter that runs this command's output as code:
	// "sh" for the curl in `curl x | tee log | sh`. A program that only reads
	// the output as data (`curl x | python3 -m json.tool`) does not count.
	RunBy string `json:"run_by,omitempty"`
	// Dir is the folder entered with cd before this command, "" when none.
	Dir string `json:"dir,omitempty"`

	word  string // the name as written, with its path and extension
	sub   bool   // inside $(...), `...` or <(...)
	xargs bool   // started by xargs, which appends the names it reads
}

const (
	maxDepth    = 4
	maxPipeline = 64   // commands looked back at in one pipeline
	maxDir      = 4096 // longest folder name kept while following cd
)

// Parse parses a command line. shell is "bash" or "powershell".
func Parse(line, shell string) []Command {
	return parse(line, shell, 0)
}

func parse(line, shell string, depth int) []Command {
	if depth > maxDepth || strings.TrimSpace(line) == "" {
		return nil
	}
	p := &parser{depth: depth}
	if shell == "powershell" {
		return p.fallback(line)
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(line), "")
	if err != nil {
		return p.fallback(line)
	}
	return p.stmts(f.Stmts)
}

// parser walks one command line and keeps track of cd.
type parser struct {
	depth int
	dir   string
}

func (p *parser) stmt(s *syntax.Stmt) []Command {
	if s == nil {
		return nil
	}
	var inputs, outputs []string
	var subs []Command
	stdin, hasStdin := "", false // text fed by a here-document or here-string
	for _, r := range s.Redirs {
		if r.Word != nil {
			subs = append(subs, p.substitutions(r.Word)...)
		}
		if r.Hdoc != nil {
			subs = append(subs, p.substitutions(r.Hdoc)...)
		}
		switch r.Op {
		case syntax.RdrIn, syntax.RdrInOut:
			if r.Word != nil {
				inputs = append(inputs, wordString(r.Word))
			}
		case syntax.RdrOut, syntax.AppOut, syntax.RdrClob, syntax.RdrAll, syntax.AppAll:
			if r.Word != nil {
				outputs = append(outputs, wordString(r.Word))
			}
		case syntax.Hdoc, syntax.DashHdoc:
			if r.Hdoc != nil {
				stdin, hasStdin = wordString(r.Hdoc), true
			}
		case syntax.WordHdoc:
			if r.Word != nil {
				stdin, hasStdin = wordString(r.Word), true
			}
		}
	}
	var out []Command
	if s.Cmd != nil {
		out = p.cmd(s.Cmd)
	}
	if len(out) == 0 && len(inputs)+len(outputs) > 0 { // a bare `< file` still opens the file
		out = []Command{{Name: "<", Dir: p.dir}}
	}
	if len(out) > 0 {
		out[0].Inputs = append(out[0].Inputs, inputs...)
		out[0].Outputs = append(out[0].Outputs, outputs...)
	}
	if hasStdin {
		for _, c := range out {
			if !c.sub && runsStdin(c) {
				markRunBy(subs, c.Name)
				out = append(out, p.nested(stdin, c.Name)...)
				break
			}
		}
	}
	return append(out, subs...)
}

func (p *parser) cmd(c syntax.Command) []Command {
	switch x := c.(type) {
	case *syntax.CallExpr:
		var words []string
		for _, w := range x.Args {
			words = append(words, wordString(w))
		}
		out := p.simple(words)
		var name string
		if len(out) > 0 {
			name = out[0].Name
		}
		// Commands inside assignments and arguments: X=$(...), echo $(...).
		for _, a := range x.Assigns {
			out = append(out, p.substitutions(a)...)
		}
		for i, w := range x.Args {
			subs := p.substitutions(w)
			if len(subs) > 0 && i > 0 && runsArg(name, words, i, w) {
				markRunBy(subs, name)
			}
			out = append(out, subs...)
		}
		return out
	case *syntax.BinaryCmd:
		left := p.stmt(x.X)
		right := p.stmt(x.Y)
		if x.Op == syntax.Pipe || x.Op == syntax.PipeAll {
			right = append(right, p.link(left, right)...)
		}
		return append(left, right...)
	case *syntax.Subshell:
		dir := p.dir
		out := p.stmts(x.Stmts)
		p.dir = dir
		return out
	case *syntax.Block:
		return p.stmts(x.Stmts)
	case *syntax.IfClause:
		out := p.stmts(x.Cond)
		out = append(out, p.stmts(x.Then)...)
		if x.Else != nil {
			out = append(out, p.cmd(x.Else)...)
		}
		return out
	case *syntax.WhileClause:
		return append(p.stmts(x.Cond), p.stmts(x.Do)...)
	case *syntax.ForClause:
		return append(p.substitutions(x.Loop), p.stmts(x.Do)...)
	case *syntax.FuncDecl:
		return p.stmt(x.Body)
	case *syntax.CaseClause:
		out := p.substitutions(x.Word)
		for _, it := range x.Items {
			out = append(out, p.stmts(it.Stmts)...)
		}
		return out
	case *syntax.TimeClause:
		return p.stmt(x.Stmt)
	case *syntax.CoprocClause:
		return p.stmt(x.Stmt)
	case *syntax.DeclClause, *syntax.TestClause, *syntax.ArithmCmd, *syntax.LetClause:
		return p.substitutions(x) // export X=$(...), [[ -n $(...) ]]
	}
	return nil
}

// link connects the last command of left to the first of right. It returns
// the commands a shell on the right would run when left prints them.
func (p *parser) link(left, right []Command) []Command {
	left = left[max(0, len(left)-maxPipeline):]
	l, r := lastMain(left), firstMain(right)
	if l == nil || r == nil {
		return nil
	}
	l.PipedTo, r.PipedFrom = r.Name, l.Name
	if r.xargs || (len(positionals(r.Args)) == 0 && takesPiped[r.Name]) {
		r.Inputs = append(r.Inputs, listed(left)...)
	}
	for _, c := range right {
		if !c.sub && runsStdin(c) {
			markRunBy(left, c.Name)
			if (l.Name == "echo" || l.Name == "printf") && len(l.Args) > 0 {
				return p.nested(strings.Join(l.Args, " "), c.Name)
			}
			break
		}
	}
	return nil
}

func lastMain(cs []Command) *Command {
	for i := len(cs) - 1; i >= 0; i-- {
		if !cs[i].sub {
			return &cs[i]
		}
	}
	return nil
}

func firstMain(cs []Command) *Command {
	for i := range cs {
		if !cs[i].sub {
			return &cs[i]
		}
	}
	return nil
}

func markRunBy(cs []Command, name string) {
	for i := range cs {
		if cs[i].RunBy == "" {
			cs[i].RunBy = name
		}
	}
}

// takesPiped are PowerShell commands that act on the files piped to them.
var takesPiped = map[string]bool{"remove-item": true, "ri": true, "rm": true, "del": true, "erase": true, "rd": true, "rmdir": true, "get-content": true, "gc": true}

// listed returns the folders whose contents a pipeline lists.
func listed(cs []Command) []string {
	for _, c := range cs {
		switch c.Name {
		case "find":
			return findRoots(c.Args)
		case "ls", "dir", "get-childitem", "gci", "get-item", "gi":
			if !c.sub {
				return positionals(c.Args)
			}
		}
	}
	return nil
}

func positionals(args []string) []string {
	var out []string
	for _, a := range args {
		if a != "" && !strings.HasPrefix(a, "-") {
			out = append(out, a)
		}
	}
	return out
}

func (p *parser) stmts(ss []*syntax.Stmt) []Command {
	var out []Command
	for _, s := range ss {
		out = append(out, p.stmt(s)...)
	}
	return out
}

// substitutions lists the commands in $(...), `...` and <(...) inside n.
func (p *parser) substitutions(n syntax.Node) []Command {
	var out []Command
	dir := p.dir
	syntax.Walk(n, func(n syntax.Node) bool {
		switch x := n.(type) {
		case *syntax.CmdSubst:
			out = append(out, p.stmts(x.Stmts)...)
		case *syntax.ProcSubst:
			out = append(out, p.stmts(x.Stmts)...)
		default:
			return true
		}
		p.dir = dir
		return false
	})
	for i := range out {
		out[i].sub = true
	}
	return out
}

// nested parses text that interpreter name runs.
func (p *parser) nested(text, name string) []Command {
	shell := "bash"
	switch {
	case psShells[name] || name == "cmd" || name == "iex" || name == "invoke-expression":
		shell = "powershell"
	case !shells[name] && name != "source" && name != "." && name != "eval":
		return nil // another language
	}
	out := parse(text, shell, p.depth+1)
	for i := range out {
		if p.dir != "" && !rooted(out[i].Dir) {
			out[i].Dir = joinDir(p.dir, out[i].Dir)
		}
	}
	return out
}

func joinDir(dir, d string) string {
	switch {
	case d == "":
		return dir
	case dir == "" || rooted(d):
		return d
	case len(dir)+len(d) > maxDir:
		return "$OLDPWD" // not known: rules skip paths with a $
	}
	return dir + "/" + d
}

// wordString renders a word with quotes removed where it is literal.
func wordString(w *syntax.Word) string {
	var b strings.Builder
	for _, p := range w.Parts {
		switch x := p.(type) {
		case *syntax.Lit:
			b.WriteString(unescape(x.Value, " ;&|()<>'\"{}[]*?!#`"))
		case *syntax.SglQuoted:
			b.WriteString(x.Value)
		case *syntax.DblQuoted:
			for _, q := range x.Parts {
				if l, ok := q.(*syntax.Lit); ok {
					b.WriteString(unescape(l.Value, "\"`"))
				} else {
					b.WriteString(expansion(q))
				}
			}
		default:
			b.WriteString(expansion(p))
		}
	}
	return b.String()
}

// unescape removes the backslash before the characters in set. Others keep
// theirs: Windows paths reach us through Git Bash too.
func unescape(s, set string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			if s[i+1] == '\n' { // line continuation
				i++
				continue
			}
			if strings.IndexByte(set, s[i+1]) >= 0 {
				i++
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// expansion renders ${HOME} like $HOME, which path checks understand.
func expansion(n syntax.Node) string {
	if s := printNode(n); s != "${HOME}" {
		return s
	}
	return "$HOME"
}

func printNode(n syntax.Node) string {
	var b strings.Builder
	_ = syntax.NewPrinter().Print(&b, n)
	return b.String()
}

// wrappers run the command that follows their own options. The value lists
// the short and long options that take the next word as their value.
var wrappers = map[string]string{
	"sudo": "ugUhpCTrtDR user group other-user host prompt close-from command-timeout role type chdir chroot", "doas": "uC",
	"env": "uC unset chdir", "nohup": "", "setsid": "", "builtin": "", "command": "", "exec": "a",
	"time": "fo format output", "nice": "n adjustment", "ionice": "cnpPu class classdata", "timeout": "sk signal kill-after", "stdbuf": "ioe input output error",
	"xargs": "nILPsdaE max-args max-lines max-procs max-chars delimiter arg-file", "busybox": "", "toybox": "", "winpty": "", "caffeinate": "tw", "unbuffer": "",
}

var shells = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "ash": true, "fish": true, "pwsh": true, "powershell": true, "cmd": true}

var psShells = map[string]bool{"pwsh": true, "powershell": true}

// takesValue reports whether option a uses the next word as its value.
func takesValue(opts, a string) bool {
	short, long, _ := strings.Cut(opts, " ")
	if name, ok := strings.CutPrefix(a, "--"); ok {
		for _, l := range strings.Fields(long) {
			if l == name {
				return true
			}
		}
		return false
	}
	for i := 1; i < len(a); i++ {
		if strings.IndexByte(short, a[i]) >= 0 {
			return i == len(a)-1 // -n 10; in -n10 the value is attached
		}
	}
	return false
}

// simple builds a Command from words, unwrapping wrappers and nested shells.
func (p *parser) simple(words []string) []Command {
	sudo, xargs, split := false, false, false
	orig := words
	for len(words) > 0 {
		n := Normalize(words[0])
		opts, ok := wrappers[n]
		if !ok {
			break
		}
		if n == "command" && len(words) > 1 && (words[1] == "-v" || words[1] == "-V") {
			break // only says where a command is
		}
		sudo = sudo || n == "sudo" || n == "doas"
		xargs = xargs || n == "xargs"
		words = words[1:]
		// skip wrapper options and env assignments (VAR=x), and timeout's duration
		for len(words) > 0 {
			w := words[0]
			if n == "env" && !split && (w == "-S" || w == "--split-string") && len(words) > 1 {
				words, split = append(tokenize(words[1]), words[2:]...), true
				continue
			}
			if strings.HasPrefix(w, "-") {
				words = words[1:]
				if takesValue(opts, w) && len(words) > 0 {
					words = words[1:]
				}
				if w == "--" {
					break
				}
				continue
			}
			if (strings.Contains(w, "=") && (n == "env" || n == "sudo" || n == "doas")) || (n == "timeout" && isDuration(w)) {
				words = words[1:]
				continue
			}
			break
		}
	}
	if len(words) == 0 {
		// A bare wrapper (e.g. `env`, `env | curl ...`) is itself the command.
		if len(orig) == 0 {
			return nil
		}
		return []Command{{Name: Normalize(orig[0]), Args: orig[1:], Sudo: sudo, Dir: p.dir}}
	}
	c := Command{Name: Normalize(words[0]), Args: words[1:], Sudo: sudo, Dir: p.dir, word: words[0], xargs: xargs}
	out := []Command{c}
	switch {
	case c.Name == "cd" || c.Name == "chdir" || c.Name == "set-location" || c.Name == "sl" || c.Name == "pushd":
		d := "~"
		if len(c.Args) > 0 {
			d = c.Args[len(c.Args)-1]
		}
		if strings.HasPrefix(d, "-") {
			d = "$OLDPWD" // not known: rules skip paths with a $
		}
		p.dir = joinDir(p.dir, d)
	case c.Name == "popd":
		p.dir = "$OLDPWD"
	case (c.Name == "eval" || c.Name == "iex" || c.Name == "invoke-expression") && len(c.Args) > 0:
		// Claude Code wraps every command as `bash -c "… && eval '<command>' …"`.
		out = append(out, p.nested(strings.Join(c.Args, " "), c.Name)...)
	case c.Name == "trap" && len(c.Args) > 1:
		out = append(out, p.nested(c.Args[0], "sh")...)
	case c.Name == "su" || c.Name == "runuser":
		for i, a := range c.Args {
			if (a == "-c" || a == "--command") && i+1 < len(c.Args) {
				out = append(out, p.nested(c.Args[i+1], "sh")...)
				break
			}
		}
	case shells[c.Name]:
		if text, ok := shellCommand(c); ok {
			out = append(out, p.nested(text, c.Name)...)
		}
	case p.depth >= maxDepth:
	case c.Name == "find":
		p.depth++
		out = append(out, p.findExec(c)...)
		p.depth--
	case c.Name == "start-process" || c.Name == "saps" || c.Name == "start":
		p.depth++
		out = append(out, p.startProcess(c)...)
		p.depth--
	}
	return out
}

// shellCommand returns the script a shell gets as an argument (-c "...").
func shellCommand(c Command) (string, bool) {
	for i := 0; i < len(c.Args); i++ {
		la := strings.ToLower(c.Args[i])
		rest := c.Args[i+1:]
		switch {
		case c.Name == "cmd":
			if la == "/c" || la == "/k" || la == "//c" || la == "//k" {
				return strings.Join(rest, " "), len(rest) > 0
			}
		case psShells[c.Name]:
			if len(la) < 2 || (la[0] != '-' && la[0] != '/') {
				continue
			}
			o := la[1:]
			if o == "ec" || strings.HasPrefix("encodedcommand", o) {
				if len(rest) == 0 {
					return "", false
				}
				return decodeUTF16(rest[0]), true
			}
			if strings.HasPrefix("command", o) {
				return strings.Join(rest, " "), len(rest) > 0
			}
			if strings.HasPrefix("file", o) {
				return "", false
			}
		default:
			if la == "" || (la[0] != '-' && la[0] != '+') {
				return "", false // a script file; what follows are its arguments
			}
			if la == "-o" || la == "+o" || la == "--rcfile" || la == "--init-file" {
				i++
				continue
			}
			if la[0] == '-' && !strings.HasPrefix(la, "--") && strings.Contains(la, "c") {
				for len(rest) > 1 && strings.HasPrefix(rest[0], "-") {
					rest = rest[1:]
				}
				return strings.Join(rest, " "), len(rest) > 0
			}
		}
	}
	return "", false
}

// decodeUTF16 decodes PowerShell's -EncodedCommand (Base64 of UTF-16LE).
func decodeUTF16(s string) string {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return ""
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

// codeFlags are the short options with which an interpreter gets its
// program as an argument, so that standard input is only data.
var codeFlags = map[string]string{"python": "cm", "pypy": "cm", "node": "ep", "perl": "eE", "ruby": "e", "php": "r", "lua": "e"}

var versionSuffix = regexp.MustCompile(`[0-9][0-9.]*$`)

// runsStdin reports whether c runs what it reads from standard input.
func runsStdin(c Command) bool {
	switch c.Name {
	case "iex", "invoke-expression":
		return true
	case "source", ".":
		return len(c.Args) > 0 && isStdin(c.Args[0])
	case "bun", "deno":
		return len(c.Args) > 0 && c.Args[len(c.Args)-1] == "-"
	case "cmd":
		return len(c.Args) == 0
	}
	if psShells[c.Name] {
		for _, a := range c.Args {
			la := strings.ToLower(a)
			if len(la) > 1 && (strings.HasPrefix("-command", la) || strings.HasPrefix("-file", la) || strings.HasPrefix("-encodedcommand", la) || strings.HasSuffix(la, ".ps1")) {
				return c.Args[len(c.Args)-1] == "-"
			}
		}
		return true
	}
	if shells[c.Name] {
		for i := 0; i < len(c.Args); i++ {
			a := c.Args[i]
			switch {
			case a == "-o" || a == "+o" || a == "--rcfile" || a == "--init-file":
				i++
			case a == "-" || a == "--":
			case strings.HasPrefix(a, "--"):
				if a == "--version" || a == "--help" {
					return false
				}
			case strings.HasPrefix(a, "-") && strings.Contains(a, "c"):
				return c.xargs && i == len(c.Args)-1 // xargs adds the script
			case strings.HasPrefix(a, "-") && strings.Contains(a, "s"):
				return true
			case !strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "+"):
				return isStdin(a)
			}
		}
		return true
	}
	flags, ok := codeFlags[versionSuffix.ReplaceAllString(c.Name, "")]
	if !ok {
		return false
	}
	for _, a := range c.Args {
		switch {
		case isStdin(a):
			return true
		case strings.HasPrefix(a, "--"):
			if a == "--version" || a == "--help" || strings.HasPrefix(a, "--eval") || strings.HasPrefix(a, "--print") {
				return false
			}
		case strings.HasPrefix(a, "-"):
			if strings.ContainsAny(a, flags) || a == "-V" || a == "-v" {
				return false
			}
		default:
			return false // a script file
		}
	}
	return true
}

func isStdin(a string) bool { return a == "-" || a == "/dev/stdin" || a == "/dev/fd/0" }

// runsArg reports whether command name runs the output of a substitution in
// its i-th word: eval "$(...)", sh -c "$(...)", bash <(...).
func runsArg(name string, words []string, i int, w *syntax.Word) bool {
	if name == "eval" {
		return true
	}
	base := versionSuffix.ReplaceAllString(name, "")
	flags, script := codeFlags[base]
	if shells[name] {
		flags, script = "c", true
	}
	if len(w.Parts) == 1 {
		if _, ok := w.Parts[0].(*syntax.ProcSubst); ok {
			return script || name == "source" || name == "."
		}
	}
	prev := words[i-1]
	return script && strings.HasPrefix(prev, "-") && !strings.HasPrefix(prev, "--") && strings.ContainsAny(prev, flags)
}

// findRoots returns the folders a find command searches.
func findRoots(args []string) []string {
	var out []string
	for _, a := range args {
		if a == "-H" || a == "-L" || a == "-P" {
			continue
		}
		if strings.HasPrefix(a, "-") || a == "(" || a == "!" {
			break
		}
		out = append(out, a)
	}
	if len(out) == 0 {
		return []string{"."}
	}
	return out
}

// findExec lists the commands find runs, with {} replaced by its folders.
func (p *parser) findExec(c Command) []Command {
	var out []Command
	for i := 0; i < len(c.Args); i++ {
		switch c.Args[i] {
		case "-exec", "-execdir", "-ok", "-okdir":
		default:
			continue
		}
		var words []string
		for i++; i < len(c.Args) && c.Args[i] != ";" && c.Args[i] != "+"; i++ {
			if c.Args[i] == "{}" {
				words = append(words, findRoots(c.Args)...)
			} else {
				words = append(words, c.Args[i])
			}
		}
		out = append(out, p.simple(words)...)
	}
	return out
}

// startProcess returns the program that Start-Process starts.
func (p *parser) startProcess(c Command) []Command {
	var words, args []string
	for i := 0; i < len(c.Args); i++ {
		la := strings.ToLower(c.Args[i])
		switch {
		case len(la) > 1 && strings.HasPrefix("-argumentlist", la) || la == "-args":
			for i+1 < len(c.Args) && (len(args) == 0 || !strings.HasPrefix(c.Args[i+1], "-")) {
				i++
				args = append(args, strings.FieldsFunc(c.Args[i], func(r rune) bool { return r == ',' || r == ' ' })...)
			}
		case len(la) > 3 && strings.HasPrefix("-workingdirectory", la), len(la) > 3 && strings.HasPrefix("-windowstyle", la), la == "-verb":
			i++
		case !strings.HasPrefix(la, "-"):
			if len(words) == 0 {
				words = append(words, c.Args[i])
			} else {
				args = append(args, c.Args[i])
			}
		}
	}
	return p.simple(append(words, args...))
}

func isDuration(s string) bool {
	if s == "" {
		return false
	}
	return s[0] >= '0' && s[0] <= '9'
}

// Normalize returns the lower-case command basename without a Windows extension.
func Normalize(name string) string {
	name = strings.ReplaceAll(name, "\\", "/")
	name = strings.ToLower(filepath.Base(name))
	for _, ext := range []string{".exe", ".cmd", ".bat", ".ps1"} {
		name = strings.TrimSuffix(name, ext)
	}
	return name
}

var psAssign = regexp.MustCompile(`^\s*(\[[\w.\[\]]+\]\s*)?\$[\w:]+\s*[+]?=\s*`)

// fallback tokenises PowerShell / unparseable lines: split on ; && || and |,
// then on whitespace respecting simple quotes. Script blocks are read too.
func (p *parser) fallback(line string) []Command {
	var out []Command
	for _, seq := range splitOutside(line, []string{";", "&&", "||", "\n"}) {
		parts := splitOutside(psAssign.ReplaceAllString(seq, ""), []string{"|"})
		var pipeline []Command
		for _, part := range parts {
			plain, blocks := cutBlocks(part)
			toks := tokenize(plain)
			if len(toks) > 1 && (toks[0] == "&" || toks[0] == ".") {
				toks = toks[1:] // call operator: & "C:\x\tool.exe" arg
			}
			cs := p.simple(toks)
			for _, b := range blocks {
				if p.depth < maxDepth {
					in := &parser{depth: p.depth + 1, dir: p.dir}
					cs = append(cs, in.fallback(b)...)
				}
			}
			if len(cs) == 0 {
				continue
			}
			var fed []Command
			if len(pipeline) > 0 {
				fed = p.link(pipeline, cs)
			}
			pipeline = append(append(pipeline, cs...), fed...)
		}
		out = append(out, pipeline...)
	}
	return out
}

// cutBlocks separates the { script blocks } of a command from the rest.
// Braces after @ or $ are hashtables and variable names, not code.
func cutBlocks(s string) (plain string, blocks []string) {
	var b strings.Builder
	var quote byte
	depth, start := 0, 0
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if ch == quote {
				quote = 0
			}
		} else {
			switch ch {
			case '\'', '"':
				quote = ch
			case '{':
				if depth > 0 || i == 0 || (s[i-1] != '@' && s[i-1] != '$') {
					if depth == 0 {
						start = i + 1
					}
					depth++
				}
			case '}':
				if depth > 0 {
					if depth--; depth == 0 {
						blocks = append(blocks, s[start:i])
						ch = ' '
					}
				}
			}
		}
		if depth == 0 {
			b.WriteByte(ch)
		}
	}
	if depth > 0 {
		blocks = append(blocks, s[start:])
	}
	return b.String(), blocks
}

func splitOutside(s string, seps []string) []string {
	var out []string
	var cur strings.Builder
	var quote byte
	depth := 0
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if ch == quote {
				quote = 0
			}
			cur.WriteByte(ch)
			continue
		}
		switch ch {
		case '\'', '"':
			quote = ch
		case '(', '{':
			depth++
		case ')', '}':
			if depth > 0 {
				depth--
			}
		}
		matched := ""
		if depth == 0 {
			for _, sep := range seps {
				if strings.HasPrefix(s[i:], sep) {
					// don't split "||" when only "|" is a separator
					if sep == "|" && strings.HasPrefix(s[i:], "||") {
						continue
					}
					matched = sep
					break
				}
			}
		}
		if matched != "" {
			out = append(out, cur.String())
			cur.Reset()
			i += len(matched) - 1
			continue
		}
		cur.WriteByte(ch)
	}
	out = append(out, cur.String())
	return out
}

func tokenize(s string) []string {
	var out []string
	var cur strings.Builder
	var quote byte
	has := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if ch == quote {
				quote = 0
			} else {
				cur.WriteByte(ch)
			}
			continue
		}
		switch ch {
		case '\'', '"':
			quote = ch
			has = true
		case ' ', '\t', '\r', '\n':
			if has || cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
				has = false
			}
		case '(', ')':
			// PowerShell: iex (iwr ...) -> treat parens as separators
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteByte(ch)
		}
	}
	if has || cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}
