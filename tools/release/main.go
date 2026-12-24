// Command release builds a signed AgentV Shield release.
//
//	go run ./tools/release keygen                      # new release key pair
//	go run ./tools/release build -version 0.2.0 -channel stable -out dist
//
// build cross-compiles agentvd and agentv for every platform, packs
// them, writes a CycloneDX SBOM per platform, SHA256SUMS and the channel
// manifest, and signs SHA256SUMS and the manifest with the release key from
// AGENTV_RELEASE_KEY (base64 seed). Without a key it builds unsigned
// (for local testing) and says so.
package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/agentv-dev/agentv-shield/internal/release"
)

var targets = []struct{ os, arch string }{
	{"windows", "amd64"}, {"windows", "arm64"}, {"darwin", "amd64"}, {"darwin", "arm64"}, {"linux", "amd64"}, {"linux", "arm64"},
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: release keygen | build -version V [-channel stable|beta] [-out dist] [-only os/arch]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		var seed, pub string
		seed, pub, err = release.GenerateKey()
		if err == nil {
			pk, _ := release.ParsePublic(pub)
			fmt.Println("Keep the private seed secret (a CI secret named AGENTV_RELEASE_KEY). Anyone holding it can ship updates.")
			fmt.Println("private seed:", seed)
			fmt.Println("public key:  ", pub)
			fmt.Println("key id:      ", release.KeyID(pk))
		}
	case "build":
		err = build(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "release:", err)
		os.Exit(1)
	}
}

func build(args []string) error {
	fs := flag.NewFlagSet("build", flag.ExitOnError)
	version := fs.String("version", "", "version, e.g. 0.2.0 or 0.2.0-beta.1")
	channel := fs.String("channel", "stable", "stable | beta")
	out := fs.String("out", "dist", "output folder (emptied first)")
	only := fs.String("only", "", "build one target, e.g. windows/amd64")
	notes := fs.String("notes", "", "release notes (one line)")
	baseURL := fs.String("base-url", "", "where the files will be published (for installers and package manifests)")
	updateURL := fs.String("update-url", "", "fixed address where the newest release is found (built into agentv for `agentv update`)")
	trays := trayFlag{}
	fs.Var(trays, "tray", "tray app built for a platform, as os-arch=path (repeatable)")
	homepage := fs.String("homepage", "https://agentv-dev.github.io", "project home page")
	_ = fs.Parse(args)
	if *version == "" || strings.HasPrefix(*version, "v") {
		return errors.New("-version is required, without a leading v")
	}
	if *channel != "stable" && *channel != "beta" {
		return errors.New("-channel must be stable or beta")
	}
	var pubB64 string
	key, keyErr := release.ParseSeed(os.Getenv("AGENTV_RELEASE_KEY"))
	if keyErr == nil {
		pubB64 = b64pub(key)
	} else {
		fmt.Println("warning: AGENTV_RELEASE_KEY not set: building UNSIGNED; these binaries cannot update themselves")
	}
	if err := os.RemoveAll(*out); err != nil {
		return err
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		return err
	}
	work, err := os.MkdirTemp("", "agentv-release-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)

	ldflags := fmt.Sprintf("-s -w -X github.com/agentv-dev/agentv-shield/daemon.Version=%s -X github.com/agentv-dev/agentv-shield/internal/release.PublicKey=%s -X github.com/agentv-dev/agentv-shield/internal/release.Channel=%s -X github.com/agentv-dev/agentv-shield/internal/release.BaseURL=%s", *version, pubB64, *channel, strings.TrimRight(*updateURL, "/"))
	m := release.Manifest{Schema: 1, Channel: *channel, Version: *version, Released: time.Now().UTC().Truncate(time.Second), Notes: *notes, Files: map[string]release.File{}}
	var sums []string
	for _, t := range targets {
		if *only != "" && *only != t.os+"/"+t.arch {
			continue
		}
		plat := t.os + "-" + t.arch
		dir := filepath.Join(work, plat)
		ext := ""
		if t.os == "windows" {
			ext = ".exe"
		}
		var bins []string
		progs := []string{"agentvd", "agentv"}
		if t.os == "windows" {
			progs = append(progs, "agentv-sensor") // optional, runs elevated
		}
		for _, b := range progs {
			p := filepath.Join(dir, b+ext)
			cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-ldflags", ldflags, "-o", p, "./cmd/"+b)
			cmd.Env = append(os.Environ(), "GOOS="+t.os, "GOARCH="+t.arch, "CGO_ENABLED=0")
			cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
			if err := cmd.Run(); err != nil {
				return fmt.Errorf("%s %s: %w", plat, b, err)
			}
			if err := codesign(t.os, p); err != nil {
				return fmt.Errorf("%s %s: signing: %w", plat, b, err)
			}
			bins = append(bins, p)
		}
		goBins := bins // the SBOM reads Go build information from these
		if src := trays[plat]; src != "" {
			p := filepath.Join(dir, "agentv-tray"+ext)
			if err := copyFile(p, src); err != nil {
				return fmt.Errorf("%s tray app: %w", plat, err)
			}
			if err := codesign(t.os, p); err != nil {
				return fmt.Errorf("%s tray app: signing: %w", plat, err)
			}
			bins = append(append([]string{}, bins...), p)
		}
		readme := filepath.Join(dir, "README.txt")
		_ = os.WriteFile(readme, []byte(readmeText(*version, len(bins) > len(goBins))), 0o644)
		// Licences of everything compiled in (required by Apache-2.0, BSD, MIT).
		notices := filepath.Join(dir, "THIRD_PARTY_NOTICES.txt")
		var pkgs []string
		for _, b := range progs {
			pkgs = append(pkgs, "./cmd/"+b)
		}
		nc := exec.Command("go", "run", "./tools/notices", "-go", strings.Join(pkgs, ","), "-goos", t.os, "-goarch", t.arch, "-deny-gpl", "-out", notices)
		nc.Stdout, nc.Stderr = os.Stdout, os.Stderr
		if err := nc.Run(); err != nil {
			return fmt.Errorf("%s: third-party notices: %w", plat, err)
		}
		if len(bins) > len(goBins) {
			if err := appendTrayNotices(notices, filepath.Join(dir, "tray-notices.txt")); err != nil {
				return fmt.Errorf("%s: tray app notices: %w", plat, err)
			}
		}
		// Our own licence and NOTICE travel with every download (Apache-2.0 §4).
		var legal []string
		for _, f := range []string{"LICENSE", "NOTICE"} {
			b, err := os.ReadFile(f)
			if err != nil {
				return fmt.Errorf("%s: %w (run from the repository root)", f, err)
			}
			dst := filepath.Join(dir, f+".txt")
			if err := os.WriteFile(dst, b, 0o644); err != nil {
				return err
			}
			legal = append(legal, dst)
		}
		if err := npmPlatform(*out, plat, t.os, t.arch, *version, bins, notices); err != nil {
			return err
		}
		if t.os == "darwin" && len(bins) > len(goBins) {
			// install.sh builds the app bundle from these.
			app, err := macAppFiles(dir, *version)
			if err != nil {
				return fmt.Errorf("%s: app bundle: %w", plat, err)
			}
			legal = append(legal, app...)
		}
		name := fmt.Sprintf("agentv_%s_%s_%s", *version, t.os, t.arch)
		var arc string
		if t.os == "windows" {
			arc = filepath.Join(*out, name+".zip")
			err = writeZip(arc, append(append(bins, readme, notices), legal...))
		} else {
			arc = filepath.Join(*out, name+".tar.gz")
			err = writeTarGz(arc, append(append(bins, readme, notices), legal...))
		}
		if err != nil {
			return err
		}
		sbom := filepath.Join(*out, name+".cdx.json")
		if err := writeSBOM(sbom, name, *version, goBins, len(bins) > len(goBins)); err != nil {
			return err
		}
		for _, f := range []string{arc, sbom} {
			sum, size, err := hashFile(f)
			if err != nil {
				return err
			}
			sums = append(sums, sum+"  "+filepath.Base(f))
			if f == arc {
				m.Files[plat] = release.File{Name: filepath.Base(f), SHA256: sum, Size: size}
			}
		}
		fmt.Printf("built %s\n", filepath.Base(arc))
	}
	sort.Strings(sums)
	sumsData := []byte(strings.Join(sums, "\n") + "\n")
	if err := os.WriteFile(filepath.Join(*out, "SHA256SUMS"), sumsData, 0o644); err != nil {
		return err
	}
	mData, _ := json.MarshalIndent(m, "", "  ")
	mFile := filepath.Join(*out, *channel+".json")
	if err := os.WriteFile(mFile, mData, 0o644); err != nil {
		return err
	}
	sha := map[string]string{}
	for k, f := range m.Files {
		sha[k] = f.SHA256
	}
	if err := packaging(*out, pkgData{Version: *version, BaseURL: strings.TrimRight(*baseURL, "/"), Homepage: *homepage, SHA: sha, PubPEM: pubPEM(pubB64)}); err != nil {
		return err
	}
	if keyErr == nil {
		_ = os.WriteFile(filepath.Join(*out, "SHA256SUMS.sig"), release.Sign(key, sumsData), 0o644)
		_ = os.WriteFile(mFile+".sig", release.Sign(key, mData), 0o644)
		pk, _ := release.ParsePublic(pubB64)
		fmt.Printf("signed with release key %s\n", release.KeyID(pk))
	}
	return nil
}

func b64pub(k ed25519.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(k.Public().(ed25519.PublicKey))
}

func readmeText(v string, tray bool) string {
	trayLine := ""
	if tray {
		trayLine = "agentv-tray  the tray app: live activity, notifications, paused actions\n"
	}
	return "AgentV Shield " + v + "\n\n" +
		"agentvd      the background daemon\n" +
		"agentv       the command-line tool\n" + trayLine + "\n" +
		"Put them in one folder on your PATH, then run:\n" +
		"  agentv service install   (start AgentV Shield at login)\n" +
		"  agentv start             (start it now)\n" +
		"  agentv setup claude-code (connect an agent)\n" +
		"  agentv doctor\n\n" +
		"Verify this download: compare its SHA-256 with SHA256SUMS, which is signed\n" +
		"with the AgentV Shield release key (SHA256SUMS.sig).\n"
}

func hashFile(p string) (string, int64, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), n, err
}

// Fixed timestamps keep archives reproducible.
var epoch = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func writeZip(dst string, files []string) error {
	f, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer f.Close()
	z := zip.NewWriter(f)
	for _, p := range files {
		h := &zip.FileHeader{Name: filepath.Base(p), Method: zip.Deflate, Modified: epoch}
		h.SetMode(0o755)
		w, err := z.CreateHeader(h)
		if err != nil {
			return err
		}
		if err := copyInto(w, p); err != nil {
			return err
		}
	}
	return z.Close()
}

func writeTarGz(dst string, files []string) error {
	f, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer f.Close()
	g := gzip.NewWriter(f)
	g.ModTime = epoch
	t := tar.NewWriter(g)
	for _, p := range files {
		st, err := os.Stat(p)
		if err != nil {
			return err
		}
		mode := int64(0o755)
		if strings.HasSuffix(p, ".txt") || strings.HasSuffix(p, ".plist") || strings.HasSuffix(p, ".icns") {
			mode = 0o644
		}
		if err := t.WriteHeader(&tar.Header{Name: filepath.Base(p), Mode: mode, Size: st.Size(), ModTime: epoch, Format: tar.FormatPAX}); err != nil {
			return err
		}
		if err := copyInto(t, p); err != nil {
			return err
		}
	}
	if err := t.Close(); err != nil {
		return err
	}
	return g.Close()
}

func copyInto(w io.Writer, p string) error {
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(w, f)
	return err
}

// writeSBOM records the Go modules compiled into the binaries (CycloneDX 1.6).
func writeSBOM(dst, name, version string, bins []string, tray bool) error {
	type comp struct {
		Type    string `json:"type"`
		Name    string `json:"name"`
		Version string `json:"version"`
		Purl    string `json:"purl,omitempty"`
		Hashes  []any  `json:"hashes,omitempty"`
	}
	seen := map[string]comp{}
	goVer := ""
	for _, b := range bins {
		bi, err := buildinfo.ReadFile(b)
		if err != nil {
			return fmt.Errorf("sbom %s: %w", b, err)
		}
		goVer = bi.GoVersion
		for _, d := range bi.Deps {
			if d.Replace != nil {
				d = d.Replace
			}
			c := comp{Type: "library", Name: d.Path, Version: d.Version, Purl: "pkg:golang/" + d.Path + "@" + d.Version}
			if strings.HasPrefix(d.Sum, "h1:") {
				c.Hashes = []any{map[string]string{"alg": "SHA-256", "content": h1Hex(d.Sum)}}
			}
			seen[d.Path] = c
		}
	}
	comps := []comp{{Type: "platform", Name: "go", Version: strings.TrimPrefix(goVer, "go"), Purl: "pkg:golang/stdlib@" + strings.TrimPrefix(goVer, "go")}}
	keys := make([]string, 0, len(seen))
	for k := range seen {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		comps = append(comps, seen[k])
	}
	if tray {
		crates, err := lockedCrates("desktop/src-tauri/Cargo.lock")
		if err != nil {
			return err
		}
		for _, c := range crates {
			comps = append(comps, comp{Type: "library", Name: c[0], Version: c[1], Purl: "pkg:cargo/" + c[0] + "@" + c[1]})
		}
	}
	doc := map[string]any{
		"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
		"metadata": map[string]any{
			"timestamp": time.Now().UTC().Format(time.RFC3339),
			"tools":     map[string]any{"components": []any{map[string]string{"type": "application", "name": "agentv-release", "version": version}}},
			"component": map[string]string{"type": "application", "name": "agentv", "version": version, "bom-ref": name},
		},
		"components": comps,
	}
	b, _ := json.MarshalIndent(doc, "", "  ")
	return os.WriteFile(dst, b, 0o644)
}

// h1Hex turns a Go module "h1:" hash (base64 SHA-256 of the module tree)
// into hex.
func h1Hex(sum string) string {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(sum, "h1:"))
	if err != nil {
		return ""
	}
	return hex.EncodeToString(raw)
}

// codesign runs the platform signing command from AGENTV_SIGN_WINDOWS
// or AGENTV_SIGN_DARWIN (a shell command; the binary path is passed as
// $1 and must be signed in place) before the binary is packed, so archives,
// checksums and the update manifest all cover the signed files.
func codesign(goos, path string) error {
	cmdline := os.Getenv("AGENTV_SIGN_" + strings.ToUpper(goos))
	if cmdline == "" {
		return nil
	}
	c := exec.Command("sh", "-c", cmdline, "sign", path)
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	return c.Run()
}
