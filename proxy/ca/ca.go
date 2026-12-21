// Package ca is AgentV Shield's local certificate authority for TLS
// inspection.
//
// Security properties (see THREAT_MODEL.md, asset A5):
//   - The CA private key never exists unencrypted on disk: it is sealed with
//     AES-256-GCM under a key held in the OS keystore.
//   - The CA certificate carries critical X.509 name constraints: it can only
//     vouch for the hosts AgentV Shield inspects (LLM providers by default).
//     A stolen CA key cannot be used to impersonate a bank or an email
//     provider to this machine.
//   - Leaf certificates are short-lived and kept only in memory.
//   - Nothing is installed into an OS trust store by this package; that is
//     an explicit, separate user action.
package ca

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	certFile   = "agentv-ca.pem"
	keyFile    = "ca-key.sealed"
	keyAAD     = "agentv-ca-key-v1"
	caLifetime = 2 * 365 * 24 * time.Hour
	leafLife   = 7 * 24 * time.Hour
	maxLeaves  = 256
)

// DefaultPermitted is the default set of DNS subtrees the CA may sign for.
// Each entry also covers its subdomains (RFC 5280 name constraints).
var DefaultPermitted = []string{
	"api.anthropic.com",
	"api.openai.com",
	"openai.azure.com",
	"githubcopilot.com",
	"openrouter.ai",
	"api.mistral.ai",
	"api.groq.com",
	"api.x.ai",
	"api.deepseek.com",
	"generativelanguage.googleapis.com",
}

// Authority signs leaf certificates for inspected hosts.
type Authority struct {
	Cert      *x509.Certificate
	CertPEM   []byte
	CertPath  string
	key       *ecdsa.PrivateKey
	leafKey   *ecdsa.PrivateKey
	permitted []string

	mu     sync.Mutex
	leaves map[string]*tls.Certificate
}

// Dir returns the CA directory inside the data dir.
func Dir(dataDir string) string { return filepath.Join(dataDir, "ca") }

// CertPath returns where the public CA certificate (PEM) lives.
func CertPath(dataDir string) string { return filepath.Join(Dir(dataDir), certFile) }

// Exists reports whether a CA has been created.
func Exists(dataDir string) bool {
	_, err := os.Stat(CertPath(dataDir))
	return err == nil
}

// LoadOrCreate loads the CA from dataDir, creating it (with the given
// permitted subtrees) if absent. sealKey must be 32 bytes.
func LoadOrCreate(dataDir string, sealKey []byte, permitted []string) (*Authority, bool, error) {
	if Exists(dataDir) {
		a, err := Load(dataDir, sealKey)
		return a, false, err
	}
	a, err := Create(dataDir, sealKey, permitted)
	return a, true, err
}

// Create generates a new CA, replacing any existing one.
func Create(dataDir string, sealKey []byte, permitted []string) (*Authority, error) {
	if len(sealKey) != 32 {
		return nil, errors.New("ca: seal key must be 32 bytes")
	}
	permitted = normalise(permitted)
	if len(permitted) == 0 {
		return nil, errors.New("ca: refusing to create an unconstrained CA")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randSerial()
	if err != nil {
		return nil, err
	}
	host, _ := os.Hostname()
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:         "AgentV Shield Local CA (" + host + ")",
			Organization:       []string{"AgentV Shield (local, this device only)"},
			OrganizationalUnit: []string{"TLS inspection of AI agent traffic"},
		},
		NotBefore:                   now.Add(-time.Hour),
		NotAfter:                    now.Add(caLifetime),
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLen:                  0,
		MaxPathLenZero:              true,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         permitted,
		SubjectKeyId:                ski(&key.PublicKey),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	dir := Dir(dataDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	sealed, err := seal(sealKey, keyDER)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	// Key first: a cert without a key is unusable, a key without a cert is ignored.
	if err := writeFile(filepath.Join(dir, keyFile), sealed, 0o600); err != nil {
		return nil, err
	}
	if err := writeFile(filepath.Join(dir, certFile), certPEM, 0o644); err != nil {
		return nil, err
	}
	return Load(dataDir, sealKey)
}

// Load reads and unseals an existing CA.
func Load(dataDir string, sealKey []byte) (*Authority, error) {
	dir := Dir(dataDir)
	certPEM, err := os.ReadFile(filepath.Join(dir, certFile))
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(certPEM)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return nil, errors.New("ca: bad certificate file")
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil, err
	}
	sealed, err := os.ReadFile(filepath.Join(dir, keyFile))
	if err != nil {
		return nil, err
	}
	keyDER, err := unseal(sealKey, sealed)
	if err != nil {
		return nil, fmt.Errorf("ca: cannot unseal CA key (keystore key changed?): %w", err)
	}
	key, err := x509.ParseECPrivateKey(keyDER)
	if err != nil {
		return nil, err
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		return nil, errors.New("ca: key does not match certificate")
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Authority{Cert: cert, CertPEM: certPEM, CertPath: filepath.Join(dir, certFile), key: key, leafKey: leafKey,
		permitted: cert.PermittedDNSDomains, leaves: map[string]*tls.Certificate{}}, nil
}

// Remove deletes the CA files (the caller removes any trust-store entry).
func Remove(dataDir string) error {
	dir := Dir(dataDir)
	var errs []error
	for _, f := range []string{keyFile, certFile} {
		if err := os.Remove(filepath.Join(dir, f)); err != nil && !os.IsNotExist(err) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Permitted returns the DNS subtrees this CA may sign for.
func (a *Authority) Permitted() []string { return append([]string(nil), a.permitted...) }

// Permits reports whether host falls inside the CA's name constraints.
func (a *Authority) Permits(host string) bool { return Within(host, a.permitted) }

// Within reports whether host equals or is a subdomain of any entry.
func Within(host string, domains []string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, d := range domains {
		d = strings.ToLower(strings.TrimPrefix(d, "."))
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

// Fingerprint is the SHA-256 of the CA certificate (hex), for display and
// trust-store lookups.
func (a *Authority) Fingerprint() string {
	s := sha256.Sum256(a.Cert.Raw)
	return hex.EncodeToString(s[:])
}

// Leaf returns a certificate for host, signed by the CA. It refuses hosts
// outside the name constraints (a client would reject them anyway).
func (a *Authority) Leaf(host string) (*tls.Certificate, error) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if !a.Permits(host) {
		return nil, fmt.Errorf("ca: %s is outside this CA's name constraints", host)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if c, ok := a.leaves[host]; ok && time.Until(c.Leaf.NotAfter) > 24*time.Hour {
		return c, nil
	}
	serial, err := randSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:   serial,
		Subject:        pkix.Name{CommonName: host},
		DNSNames:       []string{host},
		NotBefore:      now.Add(-time.Hour),
		NotAfter:       now.Add(leafLife),
		KeyUsage:       x509.KeyUsageDigitalSignature,
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		AuthorityKeyId: a.Cert.SubjectKeyId,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.Cert, &a.leafKey.PublicKey, a.key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	c := &tls.Certificate{Certificate: [][]byte{der, a.Cert.Raw}, PrivateKey: a.leafKey, Leaf: leaf}
	if len(a.leaves) >= maxLeaves {
		a.leaves = map[string]*tls.Certificate{}
	}
	a.leaves[host] = c
	return c, nil
}

func normalise(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, d := range in {
		d = strings.ToLower(strings.Trim(strings.TrimSpace(d), "."))
		if d == "" || seen[d] || !strings.Contains(d, ".") {
			continue
		}
		seen[d] = true
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

func randSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
}

func ski(pub *ecdsa.PublicKey) []byte {
	b, _ := x509.MarshalPKIXPublicKey(pub)
	s := sha256.Sum256(b)
	return s[:20]
}

func seal(key, plain []byte) ([]byte, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return g.Seal(nonce, nonce, plain, []byte(keyAAD)), nil
}

func unseal(key, sealed []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, errors.New("seal key must be 32 bytes")
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	if len(sealed) < g.NonceSize() {
		return nil, errors.New("sealed key too short")
	}
	return g.Open(nil, sealed[:g.NonceSize()], sealed[g.NonceSize():], []byte(keyAAD))
}

func writeFile(path string, b []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
