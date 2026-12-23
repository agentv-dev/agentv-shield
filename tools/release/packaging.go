package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"text/template"
)

type pkgData struct {
	Version, BaseURL, Homepage, PubPEM string
	SHA                                map[string]string // "<os>-<arch>" -> archive sha256
	Arch, Dir                          string            // nfpm only
	Tray                               bool              // nfpm only: the tray app is included
}

// pubPEM wraps a raw Ed25519 public key (base64) as an SPKI PEM for openssl.
func pubPEM(b64 string) string {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) != 32 {
		return ""
	}
	der := append([]byte{0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00}, raw...)
	return "-----BEGIN PUBLIC KEY-----\n" + base64.StdEncoding.EncodeToString(der) + "\n-----END PUBLIC KEY-----"
}

const tmplDir = "deploy/packaging"

// packaging renders the installers and package manifests into out/packaging.
func packaging(out string, d pkgData) error {
	if d.BaseURL == "" {
		fmt.Println("note: -base-url not set: installers and package manifests not generated")
		return nil
	}
	dst := filepath.Join(out, "packaging")
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	render := func(src, name string, data pkgData) error {
		t, err := template.New(filepath.Base(src)).Option("missingkey=error").Funcs(template.FuncMap{"upper": strings.ToUpper}).ParseFiles(filepath.Join(tmplDir, src))
		if err != nil {
			return err
		}
		f, err := os.Create(filepath.Join(dst, name))
		if err != nil {
			return err
		}
		defer f.Close()
		return t.Execute(f, data)
	}
	for src, name := range map[string]string{
		"install.sh.tmpl": "install.sh", "install.ps1.tmpl": "install.ps1", "agentv.rb.tmpl": "agentv.rb",
		"winget.installer.yaml.tmpl": "AgentVShield.AgentVShield.installer.yaml",
		"winget.locale.yaml.tmpl":    "AgentVShield.AgentVShield.locale.en-US.yaml",
		"winget.version.yaml.tmpl":   "AgentVShield.AgentVShield.yaml",
	} {
		if err := render(src, name, d); err != nil {
			return fmt.Errorf("%s: %w", src, err)
		}
	}
	for _, arch := range []string{"amd64", "arm64"} {
		n := d
		n.Arch, n.Dir = arch, filepath.ToSlash(filepath.Join(out, "npm", "cli-linux-"+arch, "bin"))
		if _, err := os.Stat(filepath.Join(n.Dir, "agentv-tray")); err == nil {
			n.Tray = true
		}
		if err := render("nfpm.yaml.tmpl", "nfpm-"+arch+".yaml", n); err != nil {
			return err
		}
	}
	// The installers are also published next to the archives.
	for _, n := range []string{"install.sh", "install.ps1"} {
		b, err := os.ReadFile(filepath.Join(dst, n))
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(out, n), b, 0o644); err != nil {
			return err
		}
	}
	return npmMain(out, d.Version, d.Homepage)
}

// npmPlatform writes @agentv-shield/cli-<os>-<arch>: the binaries, selected
// by npm through "os" and "cpu" (no install scripts).
func npmPlatform(out, plat, goos, goarch, version string, bins []string, notices string) error {
	dir := filepath.Join(out, "npm", "cli-"+plat)
	if err := os.MkdirAll(filepath.Join(dir, "bin"), 0o755); err != nil {
		return err
	}
	for _, b := range bins {
		data, err := os.ReadFile(b)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, "bin", filepath.Base(b)), data, 0o755); err != nil {
			return err
		}
	}
	nb, err := os.ReadFile(notices)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "THIRD_PARTY_NOTICES.txt"), nb, 0o644); err != nil {
		return err
	}
	npmOS := map[string]string{"windows": "win32", "darwin": "darwin", "linux": "linux"}[goos]
	npmCPU := map[string]string{"amd64": "x64", "arm64": "arm64"}[goarch]
	return writeJSON(filepath.Join(dir, "package.json"), map[string]any{
		"name": "@agentv-shield/cli-" + plat, "version": version,
		"description": "AgentV Shield binaries for " + plat, "os": []string{npmOS}, "cpu": []string{npmCPU},
		"files": []string{"bin", "THIRD_PARTY_NOTICES.txt"}, "preferUnplugged": true,
	})
}

func npmMain(out, version, homepage string) error {
	dir := filepath.Join(out, "npm", "agentv-shield")
	if err := os.MkdirAll(filepath.Join(dir, "bin"), 0o755); err != nil {
		return err
	}
	js, err := os.ReadFile(filepath.Join(tmplDir, "npm", "agentv.js"))
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "bin", "agentv.js"), js, 0o755); err != nil {
		return err
	}
	opt := map[string]string{}
	for _, t := range targets {
		opt["@agentv-shield/cli-"+t.os+"-"+t.arch] = version
	}
	return writeJSON(filepath.Join(dir, "package.json"), map[string]any{
		"name": "agentv-shield", "version": version, "description": "AgentV Shield: watches what AI coding agents do on your machine",
		"homepage": homepage, "license": "Apache-2.0", "bin": map[string]string{"agentv": "bin/agentv.js"},
		"optionalDependencies": opt, "engines": map[string]string{"node": ">=18"}, "files": []string{"bin"},
	})
}

func writeJSON(p string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(p, append(b, '\n'), 0o644)
}
