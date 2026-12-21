package ca

import (
	"bytes"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
)

func key() []byte { return bytes.Repeat([]byte{7}, 32) }

func TestCreateLoadAndLeaf(t *testing.T) {
	dir := t.TempDir()
	a, created, err := LoadOrCreate(dir, key(), DefaultPermitted)
	if err != nil || !created {
		t.Fatalf("create: %v %v", created, err)
	}
	if !a.Cert.PermittedDNSDomainsCritical || len(a.Cert.PermittedDNSDomains) == 0 {
		t.Fatal("CA must carry critical name constraints")
	}
	b, created, err := LoadOrCreate(dir, key(), nil)
	if err != nil || created {
		t.Fatalf("reload: %v %v", created, err)
	}
	if a.Fingerprint() != b.Fingerprint() {
		t.Fatal("reload produced a different CA")
	}
	pool := x509.NewCertPool()
	pool.AddCert(b.Cert)
	for _, host := range []string{"api.anthropic.com", "myco.openai.azure.com", "api.individual.githubcopilot.com"} {
		leaf, err := b.Leaf(host)
		if err != nil {
			t.Fatalf("%s: %v", host, err)
		}
		if _, err := leaf.Leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: pool}); err != nil {
			t.Fatalf("%s does not verify: %v", host, err)
		}
	}
	if _, err := b.Leaf("www.mybank.com"); err == nil {
		t.Fatal("Leaf must refuse hosts outside the name constraints")
	}
}

// Even if the CA key were stolen and used to sign an arbitrary host, the
// name constraints make verifiers reject the certificate.
func TestNameConstraintsEnforcedByVerifier(t *testing.T) {
	a, err := Create(t.TempDir(), key(), []string{"api.anthropic.com"})
	if err != nil {
		t.Fatal(err)
	}
	a.permitted = []string{"mybank.com"} // bypass our own check, as an attacker with the key would
	leaf, err := a.Leaf("www.mybank.com")
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(a.Cert)
	if _, err := leaf.Leaf.Verify(x509.VerifyOptions{DNSName: "www.mybank.com", Roots: pool}); err == nil {
		t.Fatal("verifier accepted a certificate outside the CA's name constraints")
	}
}

func TestKeyIsSealed(t *testing.T) {
	dir := t.TempDir()
	if _, err := Create(dir, key(), DefaultPermitted); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(Dir(dir), keyFile))
	if bytes.Contains(raw, []byte("PRIVATE KEY")) || len(raw) < 60 {
		t.Fatal("CA key file is not sealed")
	}
	if _, err := Load(dir, bytes.Repeat([]byte{8}, 32)); err == nil {
		t.Fatal("wrong seal key must fail")
	}
}

func TestRefuseUnconstrained(t *testing.T) {
	if _, err := Create(t.TempDir(), key(), nil); err == nil {
		t.Fatal("must refuse to create an unconstrained CA")
	}
}

func TestWithin(t *testing.T) {
	d := []string{"openai.azure.com"}
	if !Within("x.openai.azure.com", d) || !Within("openai.azure.com", d) || Within("evilopenai.azure.com", d) || Within("openai.azure.com.evil.io", d) {
		t.Fatal("Within boundary checks failed")
	}
}
