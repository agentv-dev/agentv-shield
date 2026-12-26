package cmdparse

import (
	"path"
	"strings"
)

// Script is a script file a command line runs, as written there.
type Script struct {
	Path  string
	Shell string // bash | powershell | cmd
	Dir   string // folder entered with cd before, "" when none
}

// Scripts lists the script files that cmds run (`bash x.sh`, `./x`,
// `powershell -File x.ps1`, `cmd /c x.bat`, `. x.sh`).
func Scripts(cmds []Command, shell string) []Script {
	var out []Script
	dir := ""
	add := func(p, sh string) {
		if p == "" || strings.ContainsAny(p, "$`*?\n") {
			return // not known before the shell expands it
		}
		out = append(out, Script{Path: p, Shell: sh, Dir: dir})
	}
	for _, c := range cmds {
		switch c.Name {
		case "cd", "chdir", "set-location", "pushd":
			if len(c.Args) > 0 {
				if d := c.Args[len(c.Args)-1]; !strings.HasPrefix(d, "-") {
					if dir != "" && !rooted(d) {
						d = dir + "/" + d
					}
					dir = d
				}
			}
			continue
		case "sh", "bash", "zsh", "dash", "ksh":
			for i := 0; i < len(c.Args); i++ {
				a := c.Args[i]
				if a == "-o" || a == "+o" || a == "-O" || a == "+O" || a == "--rcfile" || a == "--init-file" {
					i++
					continue
				}
				if strings.HasPrefix(a, "-") && a != "--" {
					if !strings.HasPrefix(a, "--") && strings.ContainsAny(a, "cs") {
						break // the script is an argument or standard input
					}
					continue
				}
				if a != "--" {
					add(a, "bash")
					break
				}
			}
			for _, f := range c.Inputs { // bash < x.sh
				add(f, "bash")
			}
			continue
		case "powershell", "pwsh":
			for i, a := range c.Args {
				la := strings.ToLower(a)
				if len(la) > 1 && strings.HasPrefix("-file", la) && i+1 < len(c.Args) {
					add(c.Args[i+1], "powershell")
					break
				}
				if !strings.HasPrefix(a, "-") && strings.HasSuffix(la, ".ps1") {
					add(a, "powershell")
					break
				}
			}
			continue
		case "source", ".", "&", "call":
			if len(c.Args) > 0 {
				if sh := scriptShell(c.Args[0]); sh != "" {
					add(c.Args[0], sh)
				} else if c.Name == "source" || (c.Name == "." && shell == "bash") {
					add(c.Args[0], "bash")
				}
			}
			continue
		}
		if sh := scriptShell(c.word); sh != "" {
			add(c.word, sh)
		} else if strings.Contains(c.word, "/") && path.Ext(c.word) == "" {
			add(c.word, "") // ./configure: the first line says what it is
		}
	}
	return out
}

func rooted(p string) bool {
	return strings.HasPrefix(p, "/") || strings.HasPrefix(p, `\`) || strings.HasPrefix(p, "~") || (len(p) > 1 && p[1] == ':')
}

func scriptShell(p string) string {
	p = strings.ToLower(p)
	switch {
	case strings.HasSuffix(p, ".sh"), strings.HasSuffix(p, ".bash"), strings.HasSuffix(p, ".zsh"):
		return "bash"
	case strings.HasSuffix(p, ".ps1"):
		return "powershell"
	case strings.HasSuffix(p, ".bat"), strings.HasSuffix(p, ".cmd"):
		return "cmd"
	}
	return ""
}

// ParseScript lists the commands in the text of a script, including those
// in functions and conditions. For PowerShell and batch files it is
// deliberately coarse: it says which commands appear, not whether they run.
func ParseScript(text, shell string) []Command {
	text = strings.ReplaceAll(strings.TrimPrefix(text, "\ufeff"), "\r\n", "\n")
	if shell == "" {
		first, _, _ := strings.Cut(text, "\n")
		switch {
		case !strings.HasPrefix(first, "#!"):
			return nil
		case strings.Contains(first, "pwsh"):
			shell = "powershell"
		case strings.HasSuffix(strings.Fields(first + " ")[0], "sh"), strings.HasSuffix(strings.TrimSpace(first), "sh"):
			shell = "bash"
		default:
			return nil // another language
		}
	}
	if shell == "bash" {
		return Parse(text, "bash")
	}
	seps, cont, comments := ";|&{}()=\n", "`\n", []string{"#"}
	if shell == "cmd" {
		seps, cont, comments = "|&()\n", "^\n", []string{"::", "rem "}
	}
	var out []Command
	for _, line := range strings.Split(strings.ReplaceAll(text, cont, " "), "\n") {
		t := strings.TrimSpace(line)
		if hasAnyPrefix(strings.ToLower(t), comments) {
			continue
		}
		var quote rune
		start := 0
		flush := func(end int) {
			if toks := tokenize(line[start:end]); len(toks) > 0 {
				toks[0] = strings.TrimPrefix(toks[0], "@") // @echo off
				out = append(out, (&parser{}).simple(toks)...)
			}
		}
		for i, ch := range line {
			switch {
			case quote != 0:
				if ch == quote {
					quote = 0
				}
			case ch == '"' || (ch == '\'' && shell != "cmd"):
				quote = ch
			case strings.ContainsRune(seps, ch):
				flush(i)
				start = i + 1
			}
		}
		flush(len(line))
	}
	return out
}

func hasAnyPrefix(s string, ps []string) bool {
	for _, p := range ps {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}
