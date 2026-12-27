package main

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agentv-dev/agentv-shield/internal/release"
)

// Copies on the beta channel only ask for beta.json, so a stable release
// must bring one.
func TestStableReleaseReachesBetaUsers(t *testing.T) {
	dir := t.TempDir()
	files, err := writeManifests(dir, release.Manifest{Schema: 1, Channel: "stable", Version: "1.0.0"})
	if err != nil {
		t.Fatal(err)
	}
	seed, _, _ := release.GenerateKey()
	key, _ := release.ParseSeed(seed)
	for _, c := range []string{"stable", "beta"} {
		b, err := os.ReadFile(filepath.Join(dir, c+".json"))
		if err != nil || string(b) != string(files[c+".json"]) {
			t.Fatalf("%s.json: %v", c, err)
		}
		m, err := release.ParseManifest(key.Public().(ed25519.PublicKey), b, release.Sign(key, b))
		if err != nil || m.Channel != c || m.Version != "1.0.0" {
			t.Fatalf("%s: %+v %v", c, m, err)
		}
	}
	if files, _ = writeManifests(t.TempDir(), release.Manifest{Schema: 1, Channel: "beta", Version: "1.1.0-beta.1"}); len(files) != 1 {
		t.Fatalf("a beta release must not touch the stable channel: %d manifests", len(files))
	}
}

func TestSumsCoverInstallersAndPackages(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	seed, _, _ := release.GenerateKey()
	key, _ := release.ParseSeed(seed)
	write("a.zip", "zip")
	sum, _, _ := hashFile(filepath.Join(dir, "a.zip"))
	old := sum + "  a.zip\n"
	write("SHA256SUMS", old)
	write("SHA256SUMS.sig", string(release.Sign(key, []byte(old))))
	for _, n := range []string{"a.msi", "a.deb", "a.rpm", "install.sh", "install.ps1", "beta.json"} {
		write(n, n)
	}
	if err := sumAll(dir, seed); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(filepath.Join(dir, "SHA256SUMS"))
	sig, _ := os.ReadFile(filepath.Join(dir, "SHA256SUMS.sig"))
	if err := release.Verify(key.Public().(ed25519.PublicKey), got, sig); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"a.zip", "a.msi", "a.deb", "a.rpm", "install.sh", "install.ps1"} {
		if !strings.Contains(string(got), "  "+n+"\n") {
			t.Errorf("%s is not listed", n)
		}
	}
	write("a.zip", "changed")
	if err := sumAll(dir, seed); err == nil {
		t.Error("a file that changed after the build was signed")
	}
}
