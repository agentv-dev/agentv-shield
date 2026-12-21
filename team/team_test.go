package team

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/agentv-dev/agentv-shield/event"
)

func TestMain(m *testing.M) {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	secretName = "team-device-secret-test-" + base64.RawURLEncoding.EncodeToString(b)
	os.Exit(m.Run())
}

type memStore struct{ evs []event.Event }

func (m *memStore) After(seq int64, limit int) ([]event.Event, int64, error) {
	var out []event.Event
	last := seq
	for i := int(seq); i < len(m.evs) && len(out) < limit; i++ {
		out = append(out, m.evs[i])
		last = int64(i + 1)
	}
	return out, last, nil
}

type fakeDash struct {
	mu       sync.Mutex
	pub      ed25519.PublicKey
	priv     ed25519.PrivateKey
	secret   string
	got      []UploadEvent
	policy   SignedPolicy
	version  int64
	revoked  bool
	tamper   bool
	lastAuth string
}

func (f *fakeDash) sign(p Policy) {
	b, _ := json.Marshal(p)
	sig := ed25519.Sign(f.priv, b)
	if f.tamper {
		b = []byte(strings.Replace(string(b), `"watch"`, `"off"`, 1))
	}
	f.policy = SignedPolicy{Payload: base64.StdEncoding.EncodeToString(b), Sig: base64.StdEncoding.EncodeToString(sig)}
	f.version = p.Version
}

func (f *fakeDash) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.URL.Path == "/api/v1/enroll" {
		var in struct {
			Token        string `json:"token"`
			DeviceSecret string `json:"device_secret"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in.Token != "enrol-ok" {
			http.Error(w, `{"error":"bad token"}`, http.StatusUnauthorized)
			return
		}
		f.secret = in.DeviceSecret
		_ = json.NewEncoder(w).Encode(EnrollResponse{OrgID: "org1", OrgName: "Acme", DeviceID: "dev1", PolicyKey: base64.StdEncoding.EncodeToString(f.pub)})
		return
	}
	f.lastAuth = r.Header.Get("Authorization")
	if f.revoked || f.lastAuth != "Bearer "+f.secret {
		http.Error(w, `{"error":"unknown device"}`, http.StatusUnauthorized)
		return
	}
	switch r.URL.Path {
	case "/api/v1/device/events":
		var in struct {
			Events []UploadEvent `json:"events"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		f.got = append(f.got, in.Events...)
		_ = json.NewEncoder(w).Encode(UploadResponse{Accepted: len(in.Events), PolicyVersion: f.version})
	case "/api/v1/device/policy":
		_ = json.NewEncoder(w).Encode(f.policy)
	default:
		http.NotFound(w, r)
	}
}

func setup(t *testing.T, n int) (*fakeDash, *httptest.Server, string, *memStore) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	f := &fakeDash{pub: pub, priv: priv}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	t.Cleanup(func() { _ = Remove(dir) })
	tok, err := DeviceToken(dir)
	if err != nil {
		t.Fatal(err)
	}
	c := &Client{Base: srv.URL, Token: tok}
	r, err := c.Enroll(context.Background(), "enrol-ok", DeviceInfo{Hostname: "h"})
	if err != nil {
		t.Fatal(err)
	}
	if err := Save(dir, &State{URL: srv.URL, OrgID: r.OrgID, OrgName: r.OrgName, DeviceID: r.DeviceID, PolicyKey: r.PolicyKey}); err != nil {
		t.Fatal(err)
	}
	ms := &memStore{}
	for i := 0; i < n; i++ {
		ms.evs = append(ms.evs, event.Event{ID: string(rune('a' + i%26)), Timestamp: time.Now(), Agent: event.Agent{Name: "claude-code"},
			Workspace: filepath.Join(testHome, "src", "shop"), Target: filepath.Join(testHome, ".aws", "credentials"), Severity: event.Warn, Details: map[string]any{"cmd": "x"}})
	}
	return f, srv, dir, ms
}

func TestEnrollBadToken(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	srv := httptest.NewServer(&fakeDash{pub: pub, priv: priv})
	defer srv.Close()
	_, err := (&Client{Base: srv.URL, Token: "x"}).Enroll(context.Background(), "nope", DeviceInfo{})
	if err == nil || !strings.Contains(err.Error(), "invalid, expired") {
		t.Fatalf("want token error, got %v", err)
	}
}

func TestSyncUploadsMetadataAndAppliesPolicy(t *testing.T) {
	f, _, dir, ms := setup(t, 1203)
	f.sign(Policy{OrgID: "org1", Version: 3, Rules: map[string]string{"rce.download_and_execute": "enforce"}})
	var applied *Policy
	s := &Syncer{Dir: dir, Store: ms, Home: testHome, Apply: func(p *Policy) error { applied = p; return nil }}
	if err := s.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.got) != 1203 {
		t.Fatalf("uploaded %d, want 1203", len(f.got))
	}
	e := f.got[0]
	if e.Details != nil || e.Target != filepath.Join("~", ".aws", "credentials") || e.Repo != "shop" {
		t.Fatalf("upload not minimised: %+v", e)
	}
	if applied == nil || applied.Rules["rce.download_and_execute"] != "enforce" {
		t.Fatalf("policy not applied: %+v", applied)
	}
	st, _ := Load(dir)
	if st.Cursor != 1203 || st.PolicyVersion != 3 || st.LastError != "" {
		t.Fatalf("state: %+v", st)
	}
	// A second round only sends a heartbeat.
	if err := s.Once(context.Background()); err != nil || len(f.got) != 1203 {
		t.Fatalf("re-upload: %v %d", err, len(f.got))
	}
	// The stored policy survives a restart and is re-verified.
	p, err := LoadPolicy(dir, st)
	if err != nil || p.Version != 3 {
		t.Fatalf("reload: %v %+v", err, p)
	}
	// Editing the stored policy on disk invalidates it.
	b, _ := os.ReadFile(filepath.Join(dir, policyFile))
	var sp SignedPolicy
	_ = json.Unmarshal(b, &sp)
	raw, _ := base64.StdEncoding.DecodeString(sp.Payload)
	sp.Payload = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(raw), "enforce", "off", 1)))
	b, _ = json.Marshal(sp)
	_ = os.WriteFile(filepath.Join(dir, policyFile), b, 0o600)
	if _, err := LoadPolicy(dir, st); err == nil {
		t.Fatal("edited policy file accepted")
	}
}

func TestContentOnlyWhenPolicySaysSo(t *testing.T) {
	f, _, dir, ms := setup(t, 2)
	f.sign(Policy{OrgID: "org1", Version: 1, UploadContent: true})
	s := &Syncer{Dir: dir, Store: ms}
	_ = s.Once(context.Background()) // uploads 2 without details, applies policy
	ms.evs = append(ms.evs, event.Event{ID: "z", Details: map[string]any{"cmd": "ls"}})
	if err := s.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.got[0].Details != nil || f.got[2].Details == nil {
		t.Fatalf("details: %+v / %+v", f.got[0].Details, f.got[2].Details)
	}
}

func TestRejectsTamperedRollbackAndForeignPolicy(t *testing.T) {
	f, _, dir, ms := setup(t, 1)
	f.tamper = true
	f.sign(Policy{OrgID: "org1", Version: 2, Rules: map[string]string{"x": "watch"}})
	s := &Syncer{Dir: dir, Store: ms, Apply: func(*Policy) error { t.Fatal("tampered policy applied"); return nil }}
	if err := s.Once(context.Background()); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("want signature error, got %v", err)
	}
	f.tamper = false
	f.sign(Policy{OrgID: "other", Version: 2})
	if err := s.Once(context.Background()); err == nil || !strings.Contains(err.Error(), "another organisation") {
		t.Fatalf("want org error, got %v", err)
	}
	f.sign(Policy{OrgID: "org1", Version: 5})
	s.Apply = nil
	if err := s.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	// The dashboard claims a newer version but serves an older one.
	f.sign(Policy{OrgID: "org1", Version: 4})
	f.version = 9
	if err := s.Once(context.Background()); err == nil || !strings.Contains(err.Error(), "older policy") {
		t.Fatalf("want rollback error, got %v", err)
	}
}

func TestRevokedDeviceStops(t *testing.T) {
	f, _, dir, ms := setup(t, 1)
	f.revoked = true
	s := &Syncer{Dir: dir, Store: ms}
	if err := s.Once(context.Background()); err != ErrRevoked {
		t.Fatalf("want ErrRevoked, got %v", err)
	}
	st, _ := Load(dir)
	if !st.Revoked {
		t.Fatal("not marked revoked")
	}
	f.revoked = false
	if err := s.Once(context.Background()); err != nil || len(f.got) != 0 {
		t.Fatalf("revoked device kept uploading: %v %d", err, len(f.got))
	}
}

func TestCheckURL(t *testing.T) {
	for in, ok := range map[string]bool{
		"https://shield.example.com":     true,
		"https://shield.example.com/":    true,
		"http://127.0.0.1:3000":          true,
		"http://localhost:3000":          true,
		"http://shield.example.com":      false,
		"ftp://x":                        false,
		"https://u:p@shield.example.com": false,
		"https://x?y=1":                  false,
		"not a url":                      false,
	} {
		if _, err := CheckURL(in); (err == nil) != ok {
			t.Errorf("%s: err=%v", in, err)
		}
	}
}

func TestMergeModes(t *testing.T) {
	m := MergeModes(map[string]string{"a": "watch", "b": "enforce"}, &Policy{Rules: map[string]string{"b": "watch", "c": "off"}})
	if m["a"] != "watch" || m["b"] != "watch" || m["c"] != "off" {
		t.Fatal(m)
	}
}

func TestLeavingDropsOrganisationPolicy(t *testing.T) {
	f, _, dir, ms := setup(t, 3)
	f.sign(Policy{OrgID: "org1", Version: 1, Rules: map[string]string{"rce.download_and_execute": "enforce"}})
	var applied *Policy
	calls := 0
	s := &Syncer{Dir: dir, Store: ms, Apply: func(p *Policy) error { applied = p; calls++; return nil }}
	if err := s.Once(context.Background()); err != nil || applied == nil || !s.Managed {
		t.Fatalf("join: %v %+v managed=%v", err, applied, s.Managed)
	}
	if err := Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := s.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if applied != nil || s.Managed || calls != 2 {
		t.Fatalf("policy still applied after leaving: %+v managed=%v calls=%d", applied, s.Managed, calls)
	}
	// Later syncs with no team do nothing.
	_ = s.Once(context.Background())
	if calls != 2 {
		t.Fatalf("applied again: %d", calls)
	}
}

// testHome is an absolute home folder in this OS's path style.
var testHome = func() string {
	if runtime.GOOS == "windows" {
		return `C:\Users\dev`
	}
	return "/home/dev"
}()
