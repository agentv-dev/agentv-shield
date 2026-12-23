// Package release defines what a signed AgentV Shield release looks like:
// archives per platform, SHA256SUMS, and a channel manifest, each signed
// with the project's Ed25519 release key. The updater trusts only the
// public key compiled into the binary.
package release

import (
	"cmp"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// PublicKey is the release public key (base64, 32 bytes), set at build time:
// -ldflags "-X github.com/agentv-dev/agentv-shield/internal/release.PublicKey=..."
// Development builds have none and refuse to update.
var PublicKey = ""

// BaseURL is where release manifests and archives are published, set at
// build time. Development builds have none.
var BaseURL = ""

// Channel is the update channel this build follows (stable or beta), set at
// build time; development builds follow stable.
var Channel = "stable"

// Signature file format: one line, "agentv-sig v1 <keyid> <base64 sig>".
const sigPrefix = "agentv-sig v1 "

// KeyID is the first 8 bytes of SHA-256 of the public key, hex.
func KeyID(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return hex.EncodeToString(h[:8])
}

// GenerateKey returns a new key pair as base64 (seed, public key).
func GenerateKey() (seed, pub string, err error) {
	p, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(k.Seed()), base64.StdEncoding.EncodeToString(p), nil
}

// ParseSeed reads a base64 private seed.
func ParseSeed(s string) (ed25519.PrivateKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != ed25519.SeedSize {
		return nil, errors.New("release key: expected a base64 Ed25519 seed (32 bytes)")
	}
	return ed25519.NewKeyFromSeed(b), nil
}

// ParsePublic reads a base64 public key.
func ParsePublic(s string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("release public key: expected base64, 32 bytes")
	}
	return ed25519.PublicKey(b), nil
}

// Sign returns the signature file content for data.
func Sign(key ed25519.PrivateKey, data []byte) []byte {
	pub := key.Public().(ed25519.PublicKey)
	return []byte(sigPrefix + KeyID(pub) + " " + base64.StdEncoding.EncodeToString(ed25519.Sign(key, data)) + "\n")
}

// Verify checks a signature file against data and pub.
func Verify(pub ed25519.PublicKey, data, sig []byte) error {
	s := strings.TrimSpace(string(sig))
	if !strings.HasPrefix(s, sigPrefix) {
		return errors.New("signature: unknown format")
	}
	f := strings.Fields(strings.TrimPrefix(s, sigPrefix))
	if len(f) != 2 {
		return errors.New("signature: malformed")
	}
	if f[0] != KeyID(pub) {
		return fmt.Errorf("signature: made with key %s, this build trusts %s", f[0], KeyID(pub))
	}
	raw, err := base64.StdEncoding.DecodeString(f[1])
	if err != nil || !ed25519.Verify(pub, data, raw) {
		return errors.New("signature: does not verify")
	}
	return nil
}

// File is one downloadable archive.
type File struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Manifest describes the current release of a channel (stable.json,
// beta.json). The updater downloads it with its .sig file.
type Manifest struct {
	Schema   int             `json:"schema"`
	Channel  string          `json:"channel"`
	Version  string          `json:"version"`
	Released time.Time       `json:"released"`
	Notes    string          `json:"notes,omitempty"`
	Files    map[string]File `json:"files"` // key: "<os>-<arch>"
	// MinVersion, if set, is the oldest version allowed to update straight
	// to this one.
	MinVersion string `json:"min_version,omitempty"`
}

// ParseManifest verifies and decodes a manifest.
func ParseManifest(pub ed25519.PublicKey, data, sig []byte) (*Manifest, error) {
	if err := Verify(pub, data, sig); err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	if m.Schema != 1 || m.Version == "" {
		return nil, errors.New("manifest: unsupported")
	}
	return &m, nil
}

// Compare compares two versions "MAJOR.MINOR.PATCH[-pre]" (a leading v is
// ignored). A pre-release sorts before its release.
func Compare(a, b string) int {
	pa, prea := split(a)
	pb, preb := split(b)
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			if pa[i] < pb[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case prea == preb:
		return 0
	case prea == "":
		return 1
	case preb == "":
		return -1
	}
	return comparePre(prea, preb)
}

// comparePre orders pre-release tags as SemVer does: dot-separated parts,
// numbers by value (beta.10 is after beta.2) and before words.
func comparePre(a, b string) int {
	a, _, _ = strings.Cut(a, "+")
	b, _, _ = strings.Cut(b, "+")
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(as) && i < len(bs); i++ {
		if as[i] == bs[i] {
			continue
		}
		na, ea := strconv.ParseUint(as[i], 10, 64)
		nb, eb := strconv.ParseUint(bs[i], 10, 64)
		switch {
		case ea == nil && eb == nil && na != nb:
			return cmp.Compare(na, nb)
		case ea == nil && eb == nil:
			continue
		case ea == nil:
			return -1
		case eb == nil:
			return 1
		}
		return strings.Compare(as[i], bs[i])
	}
	return cmp.Compare(len(as), len(bs))
}

func split(v string) ([3]int, string) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	pre := ""
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		pre, v = v[i+1:], v[:i]
	}
	var out [3]int
	for i, p := range strings.SplitN(v, ".", 3) {
		out[i], _ = strconv.Atoi(p)
	}
	return out, pre
}
