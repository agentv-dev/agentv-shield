// Command notices writes a third-party notices file: the licence and NOTICE
// texts of every dependency compiled into a Go binary, an npm package's
// production dependencies, or a Rust crate's dependencies. The release build
// puts the result next to each binary, as Apache-2.0, BSD, MIT and LGPL
// licences require.
//
//	go run ./tools/notices -go ./cmd/agentvd,./cmd/agentv -goos windows -out NOTICES.txt
//	go run ./tools/notices -npm dashboard -out dashboard/THIRD_PARTY_NOTICES.txt
//	go run ./tools/notices -cargo desktop/src-tauri -out desktop/THIRD_PARTY_NOTICES.txt
//
// -deny-gpl fails when a dependency's licence text is the GPL or AGPL (LGPL
// and dual licences that offer a permissive option only produce a warning).
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
)

type dep struct {
	Name, Version, Declared string
	Texts                   []text // licence and NOTICE files
}

type text struct{ File, Body string }

func main() {
	goPkgs := flag.String("go", "", "comma-separated Go main packages")
	goos := flag.String("goos", runtime.GOOS, "GOOS for -go")
	goarch := flag.String("goarch", runtime.GOARCH, "GOARCH for -go")
	npmDir := flag.String("npm", "", "npm package folder (production dependencies; run npm ci first)")
	cargoDir := flag.String("cargo", "", "Rust crate folder (Cargo.toml)")
	out := flag.String("out", "", "output file (default stdout)")
	title := flag.String("title", "AgentV Shield", "product name for the header")
	denyGPL := flag.Bool("deny-gpl", false, "fail if a dependency is GPL or AGPL licensed")
	flag.Parse()

	var deps []dep
	var err error
	switch {
	case *goPkgs != "":
		deps, err = goDeps(strings.Split(*goPkgs, ","), *goos, *goarch)
	case *npmDir != "":
		deps, err = npmDeps(*npmDir)
	case *cargoDir != "":
		deps, err = cargoDeps(*cargoDir)
	default:
		err = errors.New("give one of -go, -npm or -cargo")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "notices:", err)
		os.Exit(1)
	}
	for i := range deps {
		if deps[i].Declared == "" {
			deps[i].Declared = guess(deps[i].Texts)
		}
	}
	sort.Slice(deps, func(i, j int) bool { return deps[i].Name < deps[j].Name })

	var missing, gpl, weak []string
	var b bytes.Buffer
	fmt.Fprintf(&b, "THIRD-PARTY SOFTWARE NOTICES\n\n%s includes the third-party software listed below.\nEach component is provided under its own licence, reproduced here.\n\n", *title)
	for _, d := range deps {
		fmt.Fprintf(&b, "- %s %s (%s)\n", d.Name, d.Version, orUnknown(d.Declared))
	}
	for _, d := range deps {
		fmt.Fprintf(&b, "\n%s\n%s %s\nDeclared licence: %s\n", strings.Repeat("=", 78), d.Name, d.Version, orUnknown(d.Declared))
		if len(d.Texts) == 0 {
			missing = append(missing, d.Name+" "+d.Version)
			b.WriteString("\n(no licence file found in the package; see the declared licence above)\n")
		}
		for _, t := range d.Texts {
			fmt.Fprintf(&b, "\n--- %s ---\n\n%s\n", t.File, strings.TrimSpace(t.Body))
		}
		switch copyleft(d) {
		case "strong":
			gpl = append(gpl, d.Name+" "+d.Version)
		case "weak":
			weak = append(weak, d.Name+" "+d.Version)
		}
	}
	if *out == "" {
		os.Stdout.Write(b.Bytes())
	} else if err := os.WriteFile(*out, b.Bytes(), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "notices:", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "notices: %d components\n", len(deps))
	for _, m := range missing {
		fmt.Fprintln(os.Stderr, "notices: warning: no licence file:", m)
	}
	for _, w := range weak {
		fmt.Fprintln(os.Stderr, "notices: note: weak copyleft (LGPL/MPL/EPL; keep it dynamically linked or replaceable, ship source offer):", w)
	}
	for _, g := range gpl {
		fmt.Fprintln(os.Stderr, "notices: GPL/AGPL licensed:", g)
	}
	if *denyGPL && len(gpl) > 0 {
		fmt.Fprintln(os.Stderr, "notices: refusing: GPL/AGPL dependencies found (-deny-gpl)")
		os.Exit(2)
	}
}

func orUnknown(s string) string {
	if s == "" {
		return "not declared"
	}
	return s
}

var permissiveAlt = regexp.MustCompile(`(?i)\b(MIT|Apache-2\.0|BSD|ISC)\b`)

// copyleft classifies a dependency from its declared licence and texts.
func copyleft(d dep) string {
	decl := strings.ToUpper(d.Declared)
	strong := strings.Contains(decl, "AGPL") || regexp.MustCompile(`(^|[^L])GPL`).MatchString(decl)
	for _, t := range d.Texts {
		if strings.Contains(t.Body, "GNU AFFERO GENERAL PUBLIC LICENSE") || strings.Contains(t.Body, "GNU GENERAL PUBLIC LICENSE") && !strings.Contains(t.Body, "GNU LESSER GENERAL PUBLIC LICENSE") {
			strong = true
		}
	}
	// "MIT OR GPL-2.0" style dual licences: the permissive option applies.
	if strong && strings.Contains(decl, " OR ") && permissiveAlt.MatchString(decl) {
		strong = false
	}
	if strong {
		return "strong"
	}
	if (strings.Contains(decl, "LGPL") || strings.Contains(decl, "MPL") || strings.Contains(decl, "EPL")) &&
		!(strings.Contains(decl, " OR ") && permissiveAlt.MatchString(decl)) {
		return "weak"
	}
	return ""
}

// guess names the licence from its text when the package declares none
// (Go modules carry no licence metadata).
func guess(ts []text) string {
	for _, t := range ts {
		b := t.Body
		switch {
		case strings.Contains(b, "Apache License") && strings.Contains(b, "Version 2.0"):
			return "Apache-2.0 (from text)"
		case strings.Contains(b, "Mozilla Public License Version 2.0") || strings.Contains(b, "Mozilla Public License, version 2.0"):
			return "MPL-2.0 (from text)"
		case strings.Contains(b, "GNU LESSER GENERAL PUBLIC LICENSE"):
			return "LGPL (from text)"
		case strings.Contains(b, "Permission is hereby granted, free of charge"):
			return "MIT (from text)"
		case strings.Contains(b, "Redistribution and use in source and binary forms") && strings.Contains(b, "Neither the name"):
			return "BSD-3-Clause (from text)"
		case strings.Contains(b, "Redistribution and use in source and binary forms"):
			return "BSD-2-Clause (from text)"
		case strings.Contains(b, "Permission to use, copy, modify, and/or distribute"):
			return "ISC (from text)"
		}
	}
	return ""
}

var licName = regexp.MustCompile(`(?i)^(licen[cs]e|copying|notice|unlicense|copyright)([-._].*)?$`)

// licenceTexts reads LICENSE / COPYING / NOTICE files at the top of dir.
func licenceTexts(dir string) []text {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []text
	for _, e := range ents {
		if e.IsDir() || !licName.MatchString(e.Name()) {
			continue
		}
		if ext := strings.ToLower(filepath.Ext(e.Name())); ext == ".go" || ext == ".rs" || ext == ".js" || ext == ".json" || ext == ".sh" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil || len(b) > 512*1024 {
			continue
		}
		out = append(out, text{e.Name(), string(b)})
	}
	return out
}

// ---- Go ----

func goDeps(pkgs []string, goos, goarch string) ([]dep, error) {
	args := append([]string{"list", "-deps", "-f", "{{with .Module}}{{.Path}}\t{{.Version}}\t{{.Dir}}\t{{if .Replace}}{{.Replace.Dir}}{{end}}{{end}}"}, pkgs...)
	cmd := exec.Command("go", args...)
	cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0")
	cmd.Stderr = os.Stderr
	outb, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list: %w", err)
	}
	seen := map[string]bool{}
	var deps []dep
	sc := bufio.NewScanner(bytes.NewReader(outb))
	for sc.Scan() {
		f := strings.Split(sc.Text(), "\t")
		if len(f) < 3 || f[1] == "" || seen[f[0]] { // main module has no version
			continue
		}
		seen[f[0]] = true
		dir := f[2]
		if len(f) > 3 && f[3] != "" {
			dir = f[3]
		}
		deps = append(deps, dep{Name: f[0], Version: f[1], Texts: licenceTexts(dir)})
	}
	// The Go standard library and runtime are compiled into every binary.
	gr, err := exec.Command("go", "env", "GOROOT").Output()
	if err == nil {
		v, _ := exec.Command("go", "env", "GOVERSION").Output()
		deps = append(deps, dep{Name: "Go standard library", Version: strings.TrimSpace(string(v)), Declared: "BSD-3-Clause", Texts: licenceTexts(strings.TrimSpace(string(gr)))})
	}
	return deps, nil
}

// ---- npm ----

func npmDeps(dir string) ([]dep, error) {
	cmd := exec.Command(npmBin(), "ls", "--omit=dev", "--all", "--parseable")
	cmd.Dir = dir
	outb, err := cmd.Output()
	if err != nil && len(outb) == 0 { // npm ls exits 1 on peer warnings but still prints
		return nil, fmt.Errorf("npm ls: %w (run npm ci first)", err)
	}
	root, _ := filepath.Abs(dir)
	seen := map[string]bool{}
	var deps []dep
	for _, p := range strings.Split(strings.TrimSpace(string(outb)), "\n") {
		p = strings.TrimSpace(p)
		if p == "" || sameDir(p, root) {
			continue
		}
		var pj struct {
			Name, Version string
			License       any
			Licenses      []struct{ Type string }
		}
		b, err := os.ReadFile(filepath.Join(p, "package.json"))
		if err != nil || json.Unmarshal(b, &pj) != nil {
			continue
		}
		key := pj.Name + "@" + pj.Version
		if seen[key] {
			continue
		}
		seen[key] = true
		decl := ""
		switch l := pj.License.(type) {
		case string:
			decl = l
		case map[string]any:
			decl, _ = l["type"].(string)
		}
		if decl == "" && len(pj.Licenses) > 0 {
			decl = pj.Licenses[0].Type
		}
		deps = append(deps, dep{Name: pj.Name, Version: pj.Version, Declared: decl, Texts: licenceTexts(p)})
	}
	return deps, nil
}

func npmBin() string {
	if runtime.GOOS == "windows" {
		return "npm.cmd"
	}
	return "npm"
}

func sameDir(a, b string) bool {
	a, _ = filepath.Abs(a)
	return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
}

// ---- Rust ----

func cargoDeps(dir string) ([]dep, error) {
	cmd := exec.Command("cargo", "metadata", "--format-version", "1", "--locked")
	cmd.Dir = dir
	cmd.Stderr = os.Stderr
	outb, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("cargo metadata: %w", err)
	}
	var raw struct {
		Packages []struct {
			ID           string `json:"id"`
			Name         string `json:"name"`
			Version      string `json:"version"`
			License      string `json:"license"`
			ManifestPath string `json:"manifest_path"`
		} `json:"packages"`
		WorkspaceMembers []string `json:"workspace_members"`
	}
	if err := json.Unmarshal(outb, &raw); err != nil {
		return nil, err
	}
	member := map[string]bool{}
	for _, m := range raw.WorkspaceMembers {
		member[m] = true
	}
	var deps []dep
	for _, p := range raw.Packages {
		if member[p.ID] {
			continue
		}
		deps = append(deps, dep{Name: p.Name, Version: p.Version, Declared: p.License, Texts: licenceTexts(filepath.Dir(p.ManifestPath))})
	}
	return deps, nil
}
