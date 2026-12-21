// Package supply checks packages an agent is about to install: does the
// package exist (agents hallucinate names), how old and how popular is it,
// does it run install scripts, is it a near-copy of a popular name, and is
// it a known-malicious package (OSV MAL- advisories). Lookups go only to
// the package's own registry and to OSV, carry only the package name (and
// version when given), are cached, and can be turned off
// (supply_chain_lookups: false); offline checks still run.
package supply

import (
	"strings"

	"github.com/agentv-dev/agentv-shield/rules/cmdparse"
)

// Ecosystem names follow OSV (osv-schema "ecosystem" values).
const (
	Npm      = "npm"
	PyPI     = "PyPI"
	Crates   = "crates.io"
	Go       = "Go"
	RubyGems = "RubyGems"
	Composer = "Packagist"
	Homebrew = "Homebrew"
)

// Spec is one package named on an install command line.
type Spec struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"` // exact version when pinned
	Source    string `json:"source"`            // registry | url | git | path
	Manager   string `json:"manager"`
	Executes  bool   `json:"executes,omitempty"` // npx / pipx run / uvx: fetched and run at once
}

// Key identifies a spec in the cache.
func (s Spec) Key() string { return s.Ecosystem + ":" + strings.ToLower(s.Name) }

// Parse extracts package specs from parsed commands.
func Parse(cmds []cmdparse.Command) []Spec {
	var out []Spec
	for _, c := range cmds {
		out = append(out, parseOne(c)...)
	}
	return out
}

func parseOne(c cmdparse.Command) []Spec {
	name, args := c.Name, c.Args
	// python -m pip install …  /  python -m uv pip install …
	if (name == "python" || name == "python3" || name == "py") && len(args) >= 2 && args[0] == "-m" {
		name, args = args[1], args[2:]
	}
	verb := func(i int) string {
		if len(args) > i {
			return args[i]
		}
		return ""
	}
	switch name {
	case "npm", "pnpm", "yarn", "bun":
		v := verb(0)
		switch {
		case v == "install" || v == "i" || v == "add" || (name == "npm" && v == "isntall"):
			return npmSpecs(name, args[1:], false)
		case (name == "pnpm" || name == "yarn") && v == "dlx", name == "bun" && v == "x", name == "npm" && (v == "exec" || v == "x"):
			return firstOnly(npmSpecs(name, args[1:], true))
		}
	case "npx", "pnpx", "bunx":
		return firstOnly(npmSpecs(name, args, true))
	case "pip", "pip3":
		if verb(0) == "install" {
			return pySpecs(name, args[1:])
		}
	case "uv":
		switch {
		case verb(0) == "pip" && verb(1) == "install":
			return pySpecs("uv", args[2:])
		case verb(0) == "add":
			return pySpecs("uv", args[1:])
		case verb(0) == "tool" && (verb(1) == "install" || verb(1) == "run"):
			return firstOnly(pySpecs("uv", args[2:]))
		}
	case "uvx":
		return firstOnly(markExec(pySpecs("uvx", args)))
	case "pipx":
		if verb(0) == "install" || verb(0) == "run" {
			return firstOnly(markExec(pySpecs("pipx", args[1:])))
		}
	case "poetry":
		if verb(0) == "add" {
			return pySpecs("poetry", args[1:])
		}
	case "cargo":
		if verb(0) == "add" || verb(0) == "install" {
			return cargoSpecs(args[1:])
		}
	case "go":
		if verb(0) == "get" || verb(0) == "install" {
			return goSpecs(args[1:])
		}
	case "gem":
		if verb(0) == "install" {
			return gemSpecs(args[1:])
		}
	case "composer":
		if verb(0) == "require" {
			return composerSpecs(args[1:])
		}
	case "brew":
		if verb(0) == "install" {
			var out []Spec
			for _, a := range positionals(args[1:], nil) {
				out = append(out, Spec{Ecosystem: Homebrew, Name: a, Source: "registry", Manager: "brew"})
			}
			return out
		}
	}
	return nil
}

func markExec(s []Spec) []Spec {
	for i := range s {
		s[i].Executes = true
	}
	return s
}

func firstOnly(s []Spec) []Spec {
	if len(s) > 1 {
		return s[:1]
	}
	return s
}

// positionals drops flags; valueFlags take the next argument as a value.
func positionals(args []string, valueFlags map[string]bool) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			out = append(out, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") {
			if valueFlags[a] && !strings.Contains(a, "=") {
				i++
			}
			continue
		}
		out = append(out, a)
	}
	return out
}

func classifySource(a string) string {
	l := strings.ToLower(a)
	switch {
	case strings.HasPrefix(l, "git+") || strings.HasPrefix(l, "git://") || strings.HasPrefix(l, "github:") || strings.HasSuffix(l, ".git") || strings.HasPrefix(l, "git@"):
		return "git"
	case strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://"):
		return "url"
	case strings.HasPrefix(l, ".") || strings.HasPrefix(l, "/") || strings.HasPrefix(l, "~") || strings.HasPrefix(l, "file:") ||
		strings.HasSuffix(l, ".tgz") || strings.HasSuffix(l, ".whl") || strings.HasSuffix(l, ".tar.gz") || strings.HasSuffix(l, ".zip") ||
		(len(l) > 2 && l[1] == ':'):
		return "path"
	}
	return "registry"
}

var npmValueFlags = map[string]bool{"--registry": true, "--tag": true, "--prefix": true, "-C": true, "--filter": true, "-w": false, "--workspace": true, "-p": true, "--package": true, "--cache": true}

func npmSpecs(mgr string, args []string, exec bool) []Spec {
	var out []Spec
	// npx --package=foo / -p foo names the package explicitly.
	for i := 0; i < len(args); i++ {
		if (args[i] == "-p" || args[i] == "--package") && i+1 < len(args) {
			out = append(out, npmSpec(mgr, args[i+1], exec))
		} else if strings.HasPrefix(args[i], "--package=") {
			out = append(out, npmSpec(mgr, strings.TrimPrefix(args[i], "--package="), exec))
		}
	}
	if len(out) > 0 {
		return out
	}
	for _, a := range positionals(args, npmValueFlags) {
		out = append(out, npmSpec(mgr, a, exec))
	}
	return out
}

func npmSpec(mgr, a string, exec bool) Spec {
	s := Spec{Ecosystem: Npm, Manager: mgr, Source: classifySource(a), Executes: exec}
	if s.Source != "registry" {
		s.Name = a
		return s
	}
	// npm:alias@x, @scope/name@1.2.3, name@^1
	a = strings.TrimPrefix(a, "npm:")
	at := strings.LastIndex(a, "@")
	if at > 0 {
		s.Name, s.Version = a[:at], exactVersion(a[at+1:])
	} else {
		s.Name = a
	}
	return s
}

var pyValueFlags = map[string]bool{"-r": true, "--requirement": true, "-c": true, "--constraint": true, "-e": true, "--editable": true,
	"-i": true, "--index-url": true, "--extra-index-url": true, "-f": true, "--find-links": true, "--target": true, "-t": true,
	"--python": true, "-p": true, "--group": true, "--optional": true, "--extra": true, "--source": true, "--with": true, "--spec": true}

func pySpecs(mgr string, args []string) []Spec {
	var out []Spec
	for _, a := range positionals(args, pyValueFlags) {
		s := Spec{Ecosystem: PyPI, Manager: mgr, Source: classifySource(a)}
		if s.Source != "registry" {
			s.Name = a
			out = append(out, s)
			continue
		}
		name := a
		if i := strings.IndexAny(name, "=<>!~;@ "); i > 0 {
			switch {
			case strings.HasPrefix(name[i:], "=="):
				s.Version = exactVersion(strings.TrimPrefix(name[i:], "=="))
			case name[i] == '@' && mgr == "poetry": // poetry add name@1.2.3
				s.Version = exactVersion(name[i+1:])
			}
			name = name[:i]
		}
		if i := strings.IndexByte(name, '['); i > 0 {
			name = name[:i]
		}
		s.Name = name
		if s.Name != "" {
			out = append(out, s)
		}
	}
	return out
}

func cargoSpecs(args []string) []Spec {
	var out []Spec
	git := false
	for _, a := range args {
		if a == "--git" || strings.HasPrefix(a, "--git=") || a == "--path" {
			git = true
		}
	}
	for _, a := range positionals(args, map[string]bool{"--git": true, "--path": true, "--branch": true, "--tag": true, "--rev": true,
		"--features": true, "-F": true, "--version": true, "--registry": true, "--rename": true, "--package": true, "-p": true, "--root": true}) {
		s := Spec{Ecosystem: Crates, Manager: "cargo", Source: "registry"}
		if git {
			s.Source = "git"
		}
		if i := strings.IndexByte(a, '@'); i > 0 {
			s.Name, s.Version = a[:i], exactVersion(a[i+1:])
		} else {
			s.Name = a
		}
		out = append(out, s)
	}
	return out
}

func goSpecs(args []string) []Spec {
	var out []Spec
	for _, a := range positionals(args, map[string]bool{"-modfile": true, "-tags": true}) {
		if strings.HasPrefix(a, ".") || !strings.Contains(a, ".") || strings.HasSuffix(a, ".go") {
			continue // local packages, std lib, files
		}
		s := Spec{Ecosystem: Go, Manager: "go", Source: "registry"}
		if i := strings.IndexByte(a, '@'); i > 0 {
			s.Name, s.Version = a[:i], exactVersion(a[i+1:])
		} else {
			s.Name = a
		}
		s.Name = strings.TrimSuffix(s.Name, "/...")
		out = append(out, s)
	}
	return out
}

func gemSpecs(args []string) []Spec {
	var out []Spec
	version := ""
	for i := 0; i < len(args); i++ {
		if (args[i] == "-v" || args[i] == "--version") && i+1 < len(args) {
			version = exactVersion(args[i+1])
		}
	}
	for _, a := range positionals(args, map[string]bool{"-v": true, "--version": true, "-s": true, "--source": true, "-i": true, "--install-dir": true}) {
		out = append(out, Spec{Ecosystem: RubyGems, Name: a, Version: version, Manager: "gem", Source: classifySource(a)})
	}
	return out
}

func composerSpecs(args []string) []Spec {
	var out []Spec
	for _, a := range positionals(args, nil) {
		s := Spec{Ecosystem: Composer, Manager: "composer", Source: "registry"}
		if i := strings.IndexByte(a, ':'); i > 0 {
			s.Name, s.Version = a[:i], exactVersion(a[i+1:])
		} else {
			s.Name = a
		}
		out = append(out, s)
	}
	return out
}

// exactVersion keeps v only if it pins one version (no ranges or tags).
func exactVersion(v string) string {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if v == "" || strings.ContainsAny(v, "^~<>=*xX| ,") || v == "latest" || v == "next" {
		return ""
	}
	if v[0] < '0' || v[0] > '9' {
		return ""
	}
	return v
}
