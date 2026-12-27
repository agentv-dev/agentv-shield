package update

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/agentv-dev/agentv-shield/internal/release"
)

type fakeRelease struct {
	files map[string][]byte
}

func (f *fakeRelease) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, ok := f.files[strings.TrimPrefix(r.URL.Path, "/")]
	if !ok {
		http.NotFound(w, r)
		return
	}
	_, _ = w.Write(b)
}

func publish(t *testing.T, key ed25519.PrivateKey, version string, content string) *fakeRelease {
	t.Helper()
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for _, n := range names(runtime.GOOS) {
		w, _ := z.Create(n)
		_, _ = w.Write([]byte(n + " " + content))
	}
	_ = z.Close()
	arc := buf.Bytes()
	name := "agentv_" + version + "_x.zip"
	sum := sha256.Sum256(arc)
	m := release.Manifest{Schema: 1, Channel: "stable", Version: version, Released: time.Now(),
		Files: map[string]release.File{runtime.GOOS + "-" + runtime.GOARCH: {Name: name, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(arc))}}}
	mb, _ := json.Marshal(m)
	return &fakeRelease{files: map[string][]byte{"stable.json": mb, "stable.json.sig": release.Sign(key, mb), name: arc}}
}

func setup(t *testing.T) (string, ed25519.PrivateKey) {
	dir := t.TempDir()
	for _, n := range names(runtime.GOOS) {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(n+" v1"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	return dir, key
}

func read(t *testing.T, dir string) string {
	b, _ := os.ReadFile(filepath.Join(dir, names(runtime.GOOS)[0]))
	return string(b)
}

func TestUpdateAndRollback(t *testing.T) {
	dir, key := setup(t)
	srv := httptest.NewServer(publish(t, key, "0.3.0", "v2"))
	defer srv.Close()
	o := Options{BaseURL: srv.URL, Current: "0.2.0", Pub: key.Public().(ed25519.PublicKey), InstallDir: dir}
	m, newer, err := Check(context.Background(), o)
	if err != nil || !newer || m.Version != "0.3.0" {
		t.Fatalf("check: %v %v %+v", err, newer, m)
	}
	if err := Apply(context.Background(), o, m); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(read(t, dir), "v2") {
		t.Fatalf("not updated: %s", read(t, dir))
	}
	if err := Rollback(dir); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(read(t, dir), "v1") {
		t.Fatalf("not rolled back: %s", read(t, dir))
	}
	// Up-to-date: not newer, and Apply refuses a downgrade or same version.
	o.Current = "0.3.0"
	if _, newer, _ := Check(context.Background(), o); newer {
		t.Fatal("same version reported as newer")
	}
	if err := Apply(context.Background(), o, m); err == nil {
		t.Fatal("re-applied the same version")
	}
}

func TestRefusesTamperedOrForeign(t *testing.T) {
	dir, key := setup(t)
	rel := publish(t, key, "0.3.0", "v2")
	srv := httptest.NewServer(rel)
	defer srv.Close()
	pub := key.Public().(ed25519.PublicKey)

	// Archive swapped after signing.
	for n := range rel.files {
		if strings.HasSuffix(n, ".zip") {
			rel.files[n] = append(rel.files[n], 0)
		}
	}
	o := Options{BaseURL: srv.URL, Current: "0.2.0", Pub: pub, InstallDir: dir}
	m, _, err := Check(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if err := Apply(context.Background(), o, m); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("tampered archive accepted: %v", err)
	}
	if !strings.HasSuffix(read(t, dir), "v1") {
		t.Fatal("binaries changed after a failed update")
	}

	// Manifest signed by someone else.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	srv2 := httptest.NewServer(publish(t, other, "9.9.9", "evil"))
	defer srv2.Close()
	if _, _, err := Check(context.Background(), Options{BaseURL: srv2.URL, Current: "0.2.0", Pub: pub, InstallDir: dir}); err == nil {
		t.Fatal("foreign signature accepted")
	}

	// No key compiled in; plain http to a remote host.
	if _, _, err := Check(context.Background(), Options{BaseURL: srv.URL, Current: "0.2.0", InstallDir: dir}); err == nil {
		t.Fatal("update without a release key")
	}
	if _, err := CheckURL("http://updates.example.com"); err == nil {
		t.Fatal("plain http accepted")
	}
	if _, err := CheckURL("https://u:p@updates.example.com"); err == nil {
		t.Fatal("credentials in URL accepted")
	}
}

func TestCompare(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{{"0.2.0", "0.1.9", 1}, {"0.2.0", "0.2.0", 0}, {"0.2.0-beta.1", "0.2.0", -1}, {"v1.0.0", "0.9.9", 1}, {"0.10.0", "0.9.0", 1}, {"0.2.0-beta.2", "0.2.0-beta.1", 1},
		{"0.9.0-beta.10", "0.9.0-beta.2", 1}, {"0.9.0-beta.2", "0.9.0-beta.10", -1}, {"0.9.0-beta", "0.9.0-beta.1", -1}, {"0.9.0-rc.1", "0.9.0-beta.9", 1}, {"0.9.0-1", "0.9.0-beta", -1}} {
		if got := release.Compare(c.a, c.b); got != c.want {
			t.Errorf("Compare(%s,%s)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}

// The tray app is replaced and rolled back with the rest, and an archive
// without one still installs.
func TestTrayIsOptional(t *testing.T) {
	dir, key := setup(t)
	tray := optional(runtime.GOOS)[0]
	if err := os.WriteFile(filepath.Join(dir, tray), []byte("tray v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	rel := publish(t, key, "0.3.0", "v2")
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for _, n := range append(names(runtime.GOOS), tray) {
		w, _ := z.Create(n)
		_, _ = w.Write([]byte("v2"))
	}
	_ = z.Close()
	name := "agentv_0.3.0_x.zip"
	sum := sha256.Sum256(buf.Bytes())
	m := release.Manifest{Schema: 1, Channel: "stable", Version: "0.3.0", Released: time.Now(),
		Files: map[string]release.File{runtime.GOOS + "-" + runtime.GOARCH: {Name: name, SHA256: hex.EncodeToString(sum[:]), Size: int64(buf.Len())}}}
	mb, _ := json.Marshal(m)
	rel.files = map[string][]byte{"stable.json": mb, "stable.json.sig": release.Sign(key, mb), name: buf.Bytes()}
	srv := httptest.NewServer(rel)
	defer srv.Close()
	o := Options{BaseURL: srv.URL, Current: "0.2.0", Pub: key.Public().(ed25519.PublicKey), InstallDir: dir}
	mm, _, err := Check(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if err := Apply(context.Background(), o, mm); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, tray)); string(b) != "v2" {
		t.Fatalf("tray not updated: %q", b)
	}
	if err := Rollback(dir); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, tray)); string(b) != "tray v1" {
		t.Fatalf("tray not rolled back: %q", b)
	}
}

// A connection that keeps dropping, or goes silent, must not lose the
// progress made.
func TestDownloadResumes(t *testing.T) {
	defer func(a, b time.Duration) { stallTimeout, retryDelay = a, b }(stallTimeout, retryDelay)
	stallTimeout, retryDelay = 200*time.Millisecond, time.Millisecond
	want := bytes.Repeat([]byte("0123456789"), 50_000)
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if requests == 3 {
			http.Error(w, "busy", http.StatusBadGateway)
			return
		}
		from := 0
		if h := r.Header.Get("Range"); h != "" {
			_, _ = fmt.Sscanf(h, "bytes=%d-", &from)
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", from, len(want)-1, len(want)))
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(want)-from))
		if from > 0 {
			w.WriteHeader(http.StatusPartialContent)
		}
		_, _ = w.Write(want[from:min(from+200_000, len(want))])
		w.(http.Flusher).Flush()
		if requests == 1 {
			<-r.Context().Done() // silent, not closed
		}
	}))
	defer srv.Close()
	var seen int64
	got, err := download(context.Background(), srv.Client(), srv.URL, 1<<20, func(n int64) { seen = n })
	if err != nil || !bytes.Equal(got, want) || seen != int64(len(want)) {
		t.Fatalf("got %d bytes, %v", len(got), err)
	}
	if requests != 4 {
		t.Errorf("%d requests, want 4", requests)
	}
	if _, err := download(context.Background(), srv.Client(), srv.URL, 1000, func(int64) {}); err == nil {
		t.Error("size limit ignored")
	}
	gone := httptest.NewServer(http.NotFoundHandler())
	defer gone.Close()
	if _, err := download(context.Background(), gone.Client(), gone.URL, 1000, func(int64) {}); err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("404: %v", err)
	}
}
