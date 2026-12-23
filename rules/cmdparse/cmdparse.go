// Package cmdparse turns a shell command line into a flat list of simple
// commands with pipe relationships, so rules can reason about
// "curl ... | sh" or "rm -rf <path>" without regex guesswork.
//
// POSIX/bash input is parsed with mvdan.cc/sh. PowerShell and anything the
// parser rejects falls back to a conservative tokenizer. Wrappers such as
// sudo/env/nohup and nested `bash -c "..."` are unwrapped.
package cmdparse

import (
	"path/filepath"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// Command is one simple command.
type Command struct {
	Name      string   `json:"name"` // basename, lower-case, without .exe
	Args      []string `json:"args"`
	PipedTo   string   `json:"piped_to,omitempty"`   // name of the next command in a pipeline
	PipedFrom string   `json:"piped_from,omitempty"` // name of the previous command in a pipeline
	Sudo      bool     `json:"sudo,omitempty"`
	// Inputs are files read through input redirection (`wc -l < .env`).
	Inputs []string `json:"inputs,omitempty"`

	word string // the name as written, with its path and extension
}

const maxDepth = 4

// Parse parses a command line. shell is "bash" or "powershell".
func Parse(line, shell string) []Command {
	return parse(line, shell, 0)
}

func parse(line, shell string, depth int) []Command {
	if depth > maxDepth || strings.TrimSpace(line) == "" {
		return nil
	}
	if shell == "powershell" {
		return fallback(line, depth)
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(line), "")
	if err != nil {
		return fallback(line, depth)
	}
	var out []Command
	for _, st := range f.Stmts {
		out = append(out, stmt(st, depth)...)
	}
	return out
}

func stmt(s *syntax.Stmt, depth int) []Command {
	if s == nil {
		return nil
	}
	var inputs []string
	for _, r := range s.Redirs {
		// < file, <> file (here-strings and here-docs are not files)
		if (r.Op == syntax.RdrIn || r.Op == syntax.RdrInOut) && r.Word != nil {
			inputs = append(inputs, wordString(r.Word))
		}
	}
	if s.Cmd == nil {
		if len(inputs) > 0 { // a bare `< file` still opens the file
			return []Command{{Name: "<", Inputs: inputs}}
		}
		return nil
	}
	out := cmd(s.Cmd, depth)
	if len(inputs) > 0 && len(out) > 0 {
		out[0].Inputs = append(out[0].Inputs, inputs...)
	}
	return out
}

func cmd(c syntax.Command, depth int) []Command {
	switch x := c.(type) {
	case *syntax.CallExpr:
		var words []string
		for _, w := range x.Args {
			words = append(words, wordString(w))
		}
		var out []Command
		// command substitutions inside arguments: $(curl ... ) etc.
		for _, w := range x.Args {
			out = append(out, substitutions(w, depth)...)
		}
		return append(simple(words, depth), out...)
	case *syntax.BinaryCmd:
		left := stmt(x.X, depth)
		right := stmt(x.Y, depth)
		if (x.Op == syntax.Pipe || x.Op == syntax.PipeAll) && len(left) > 0 && len(right) > 0 {
			l := &left[len(left)-1]
			r := &right[0]
			l.PipedTo = r.Name
			r.PipedFrom = l.Name
		}
		return append(left, right...)
	case *syntax.Subshell:
		return stmts(x.Stmts, depth)
	case *syntax.Block:
		return stmts(x.Stmts, depth)
	case *syntax.IfClause:
		out := stmts(x.Cond, depth)
		out = append(out, stmts(x.Then, depth)...)
		if x.Else != nil {
			out = append(out, cmd(x.Else, depth)...)
		}
		return out
	case *syntax.WhileClause:
		return append(stmts(x.Cond, depth), stmts(x.Do, depth)...)
	case *syntax.ForClause:
		return stmts(x.Do, depth)
	case *syntax.FuncDecl:
		return stmt(x.Body, depth)
	case *syntax.CaseClause:
		var out []Command
		for _, it := range x.Items {
			out = append(out, stmts(it.Stmts, depth)...)
		}
		return out
	}
	return nil
}

func stmts(ss []*syntax.Stmt, depth int) []Command {
	var out []Command
	for _, s := range ss {
		out = append(out, stmt(s, depth)...)
	}
	return out
}

func substitutions(w *syntax.Word, depth int) []Command {
	var out []Command
	syntax.Walk(w, func(n syntax.Node) bool {
		if cs, ok := n.(*syntax.CmdSubst); ok {
			out = append(out, stmts(cs.Stmts, depth)...)
			return false
		}
		return true
	})
	return out
}

// wordString renders a word with quotes removed where it is literal.
func wordString(w *syntax.Word) string {
	var b strings.Builder
	for _, p := range w.Parts {
		switch x := p.(type) {
		case *syntax.Lit:
			b.WriteString(x.Value)
		case *syntax.SglQuoted:
			b.WriteString(x.Value)
		case *syntax.DblQuoted:
			for _, q := range x.Parts {
				if l, ok := q.(*syntax.Lit); ok {
					b.WriteString(l.Value)
				} else {
					b.WriteString(printNode(q))
				}
			}
		default:
			b.WriteString(printNode(p))
		}
	}
	return b.String()
}

func printNode(n syntax.Node) string {
	var b strings.Builder
	_ = syntax.NewPrinter().Print(&b, n)
	return b.String()
}

var wrappers = map[string]bool{"sudo": true, "doas": true, "env": true, "nohup": true, "time": true, "command": true, "exec": true, "nice": true, "timeout": true, "xargs": true, "stdbuf": true}

var shells = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "fish": true, "pwsh": true, "powershell": true, "cmd": true}

// simple builds a Command from words, unwrapping wrappers and nested shells.
func simple(words []string, depth int) []Command {
	sudo := false
	orig := words
	for len(words) > 0 {
		n := Normalize(words[0])
		if !wrappers[n] {
			break
		}
		if n == "sudo" || n == "doas" {
			sudo = true
		}
		words = words[1:]
		// skip wrapper options and env assignments (VAR=x), and timeout's duration
		for len(words) > 0 && (strings.HasPrefix(words[0], "-") || strings.Contains(words[0], "=") || (n == "timeout" && isDuration(words[0]))) {
			words = words[1:]
		}
	}
	if len(words) == 0 {
		// A bare wrapper (e.g. `env`, `env | curl ...`) is itself the command.
		if len(orig) == 0 {
			return nil
		}
		return []Command{{Name: Normalize(orig[0]), Args: orig[1:], Sudo: sudo}}
	}
	c := Command{Name: Normalize(words[0]), Args: words[1:], Sudo: sudo, word: words[0]}
	out := []Command{c}
	// eval runs its arguments as a script (Claude Code wraps every command
	// as `bash -c "… && eval '<command>' …"`).
	if c.Name == "eval" && len(c.Args) > 0 {
		out = append(out, parse(strings.Join(c.Args, " "), "bash", depth+1)...)
	}
	if shells[c.Name] {
		for i, a := range c.Args {
			la := strings.ToLower(a)
			if (la == "-c" || la == "/c" || la == "-command" || la == "-lc" || la == "-ic") && i+1 < len(c.Args) {
				inner := "bash"
				if c.Name == "pwsh" || c.Name == "powershell" || c.Name == "cmd" {
					inner = "powershell"
				}
				out = append(out, parse(strings.Join(c.Args[i+1:], " "), inner, depth+1)...)
				break
			}
		}
	}
	return out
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

// fallback tokenises PowerShell / unparseable lines: split on ; && || and |,
// then on whitespace respecting simple quotes.
func fallback(line string, depth int) []Command {
	var out []Command
	for _, seq := range splitOutside(line, []string{";", "&&", "||", "\n"}) {
		parts := splitOutside(seq, []string{"|"})
		var pipeline []Command
		for _, p := range parts {
			toks := tokenize(p)
			cs := simple(toks, depth)
			if len(cs) == 0 {
				continue
			}
			pipeline = append(pipeline, cs...)
		}
		// link consecutive top-level members of the pipeline
		for i := 0; i+1 < len(pipeline); i++ {
			if pipeline[i].PipedTo == "" && pipeline[i+1].PipedFrom == "" && len(parts) > 1 {
				pipeline[i].PipedTo = pipeline[i+1].Name
				pipeline[i+1].PipedFrom = pipeline[i].Name
			}
		}
		out = append(out, pipeline...)
	}
	return out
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
