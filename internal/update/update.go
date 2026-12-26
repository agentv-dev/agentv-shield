// Package update installs signed AgentV Shield releases in place and can
// roll back to the previous version.
//
// Trust: the channel manifest must verify with the release public key
// compiled into this binary; the archive must match the manifest's
// SHA-256. Only https (or plain http to a loopback address, for testing)
// is accepted, and versions are never downgraded except by --rollback.
package update

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/agentv-dev/agentv-shield/internal/release"
)

// MaxArchive bounds a download.
const MaxArchive = 256 << 20

// Options says where and what to update.
type Options struct {
	BaseURL    string
	Channel    string
	Current    string
	Pub        ed25519.PublicKey
	InstallDir string // folder holding agentvd and agentv
	Client     *http.Client
	GOOS       string
	GOARCH     string
	// Progress, if set, is called while the archive downloads.
	Progress func(done, total int64)
}

func (o *Options) defaults() {
	if o.Client == nil {
		// No proxy from the environment: an agent's gateway settings must
		// not be able to redirect updates. No limit on the whole download
		// either: a slow connection may need an hour, a dead one is noticed
		// by stallTimeout.
		o.Client = &http.Client{Transport: &http.Transport{Proxy: nil, TLSHandshakeTimeout: 30 * time.Second, ResponseHeaderTimeout: time.Minute}}
	}
	if o.GOOS == "" {
		o.GOOS, o.GOARCH = runtime.GOOS, runtime.GOARCH
	}
	if o.Channel == "" {
		o.Channel = "stable"
	}
}

// CheckURL accepts https, and http only for loopback hosts.
func CheckURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil || u.Host == "" {
		return nil, errors.New("update URL: not a URL")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("update URL: no credentials, query or fragment")
	}
	if u.Scheme == "https" {
		return u, nil
	}
	if ip := net.ParseIP(u.Hostname()); u.Scheme == "http" && (u.Hostname() == "localhost" || (ip != nil && ip.IsLoopback())) {
		return u, nil
	}
	return nil, errors.New("update URL: must be https")
}

// Names of the files an archive must contain.
func names(goos string) []string {
	ext := ""
	if goos == "windows" {
		ext = ".exe"
	}
	return []string{"agentvd" + ext, "agentv" + ext}
}

// optional lists files an archive may contain. They are installed when
// present; platforms without the tray app simply lack it.
func optional(goos string) []string {
	if goos == "windows" {
		return []string{"agentv-tray.exe"}
	}
	return []string{"agentv-tray"}
}

// Check fetches and verifies the channel manifest. newer reports whether it
// is a later version than Current.
func Check(ctx context.Context, o Options) (m *release.Manifest, newer bool, err error) {
	o.defaults()
	if len(o.Pub) == 0 {
		return nil, false, errors.New("this build has no release key (a development build): update it from source")
	}
	base, err := CheckURL(o.BaseURL)
	if err != nil {
		return nil, false, err
	}
	data, err := get(ctx, o.Client, base.String()+"/"+o.Channel+".json", 1<<20)
	if err != nil {
		return nil, false, err
	}
	sig, err := get(ctx, o.Client, base.String()+"/"+o.Channel+".json.sig", 4096)
	if err != nil {
		return nil, false, err
	}
	m, err = release.ParseManifest(o.Pub, data, sig)
	if err != nil {
		return nil, false, err
	}
	if m.Channel != o.Channel {
		return nil, false, fmt.Errorf("manifest is for channel %q, not %q", m.Channel, o.Channel)
	}
	return m, release.Compare(m.Version, o.Current) > 0, nil
}

// Apply downloads the archive for this platform, verifies it and replaces
// the binaries, keeping the previous ones as <name>.old for Rollback.
func Apply(ctx context.Context, o Options, m *release.Manifest) error {
	o.defaults()
	if release.Compare(m.Version, o.Current) <= 0 {
		return fmt.Errorf("%s is not newer than %s", m.Version, o.Current)
	}
	if m.MinVersion != "" && release.Compare(o.Current, m.MinVersion) < 0 {
		return fmt.Errorf("%s needs %s or later first", m.Version, m.MinVersion)
	}
	f, ok := m.Files[o.GOOS+"-"+o.GOARCH]
	if !ok {
		return fmt.Errorf("release %s has no build for %s/%s", m.Version, o.GOOS, o.GOARCH)
	}
	if strings.ContainsAny(f.Name, `/\`) || f.Name == "" {
		return errors.New("manifest: bad file name")
	}
	base, err := CheckURL(o.BaseURL)
	if err != nil {
		return err
	}
	data, err := download(ctx, o.Client, base.String()+"/"+url.PathEscape(f.Name), MaxArchive, func(n int64) {
		if o.Progress != nil {
			o.Progress(n, f.Size)
		}
	})
	if err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != strings.ToLower(f.SHA256) {
		return errors.New("download does not match the signed checksum")
	}
	files, err := extract(f.Name, data, names(o.GOOS), optional(o.GOOS))
	if err != nil {
		return err
	}
	return install(o.InstallDir, files)
}

var (
	stallTimeout = time.Minute // give up on a connection that sends nothing
	retryDelay   = 2 * time.Second
)

// maxFailures bounds attempts in a row that bring no new data.
const maxFailures = 5

type statusError struct {
	code int
	msg  string
}

func (e *statusError) Error() string { return e.msg }

// download fetches u and continues where it stopped when the connection
// drops. The caller checks the hash, so a file that changed in between is
// noticed.
func download(ctx context.Context, c *http.Client, u string, max int64, progress func(int64)) ([]byte, error) {
	var data []byte
	for failures := 0; ; {
		before := len(data)
		var err error
		data, err = downloadPart(ctx, c, u, max, data, progress)
		if err == nil {
			return data, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var se *statusError
		if errors.As(err, &se) && se.code < 500 && se.code != http.StatusTooManyRequests {
			return nil, err
		}
		if len(data) > before {
			failures = 0
		} else if failures++; failures >= maxFailures {
			return nil, fmt.Errorf("download failed: %w", err)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(retryDelay):
		}
	}
}

// downloadPart appends to data what one request brings.
func downloadPart(ctx context.Context, c *http.Client, u string, max int64, data []byte, progress func(int64)) ([]byte, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return data, err
	}
	req.Header.Set("User-Agent", "agentv-updater")
	if len(data) > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", len(data)))
	}
	resp, err := c.Do(req)
	if err != nil {
		return data, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusPartialContent && len(data) > 0 && strings.HasPrefix(resp.Header.Get("Content-Range"), fmt.Sprintf("bytes %d-", len(data))):
	case resp.StatusCode == http.StatusOK:
		data = nil // the server starts from the beginning
	default:
		return data, &statusError{resp.StatusCode, fmt.Sprintf("GET %s: %s", u, resp.Status)}
	}
	stall := time.AfterFunc(stallTimeout, cancel)
	defer stall.Stop()
	buf := make([]byte, 64<<10)
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			stall.Reset(stallTimeout)
			data = append(data, buf[:n]...)
			if int64(len(data)) > max {
				return nil, &statusError{http.StatusRequestEntityTooLarge, fmt.Sprintf("GET %s: too large", u)}
			}
			progress(int64(len(data)))
		}
		if err == io.EOF {
			return data, nil
		}
		if err != nil {
			return data, err
		}
	}
}

// get fetches a small file.
func get(ctx context.Context, c *http.Client, u string, max int64) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "agentv-updater")
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("GET %s: %s", u, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("GET %s: too large", u)
	}
	return b, nil
}

// extract returns the wanted files, and the optional ones it finds, from a
// zip or tar.gz.
func extract(name string, data []byte, want, opt []string) (map[string][]byte, error) {
	need := map[string]bool{}
	for _, w := range append(append([]string{}, want...), opt...) {
		need[w] = true
	}
	out := map[string][]byte{}
	take := func(n string, r io.Reader) error {
		if !need[n] {
			return nil
		}
		b, err := io.ReadAll(io.LimitReader(r, MaxArchive))
		out[n] = b
		return err
	}
	switch {
	case strings.HasSuffix(name, ".zip"):
		z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return nil, err
		}
		for _, f := range z.File {
			rc, err := f.Open()
			if err != nil {
				return nil, err
			}
			err = take(f.Name, rc)
			rc.Close()
			if err != nil {
				return nil, err
			}
		}
	case strings.HasSuffix(name, ".tar.gz"):
		g, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, err
		}
		t := tar.NewReader(g)
		for {
			h, err := t.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return nil, err
			}
			if h.Typeflag == tar.TypeReg {
				if err := take(h.Name, t); err != nil {
					return nil, err
				}
			}
		}
	default:
		return nil, errors.New("unknown archive type")
	}
	for _, w := range want {
		if len(out[w]) == 0 {
			return nil, fmt.Errorf("archive lacks %s", w)
		}
	}
	return out, nil
}

// install writes <name>.new, moves the current file to <name>.old and the
// new one into place. A running executable can be renamed on every OS.
func install(dir string, files map[string][]byte) error {
	done := []string{}
	undo := func() {
		for _, n := range done {
			p := filepath.Join(dir, n)
			_ = os.Remove(p)
			_ = os.Rename(p+".old", p)
		}
	}
	for n, b := range files {
		p := filepath.Join(dir, n)
		if err := os.WriteFile(p+".new", b, 0o755); err != nil {
			undo()
			return err
		}
		clearOld(p + ".old")
		if _, err := os.Stat(p); err == nil {
			if err := os.Rename(p, p+".old"); err != nil {
				_ = os.Remove(p + ".new")
				undo()
				return err
			}
		}
		if err := os.Rename(p+".new", p); err != nil {
			_ = os.Rename(p+".old", p)
			undo()
			return err
		}
		done = append(done, n)
	}
	return nil
}

// clearOld removes a previous .old file; if it is still running (Windows
// refuses), it is moved aside to be removed next time.
func clearOld(p string) {
	if err := os.Remove(p); err == nil || os.IsNotExist(err) {
		return
	}
	_ = os.Rename(p, fmt.Sprintf("%s.%d", p, time.Now().UnixNano()))
}

// Rollback restores the previous binaries kept by the last update.
func Rollback(dir string) error {
	n := names(runtime.GOOS)
	for _, x := range n {
		if _, err := os.Stat(filepath.Join(dir, x+".old")); err != nil {
			return errors.New("no previous version to roll back to")
		}
	}
	for _, x := range optional(runtime.GOOS) {
		if _, err := os.Stat(filepath.Join(dir, x+".old")); err == nil {
			n = append(n, x)
		}
	}
	for _, x := range n {
		p := filepath.Join(dir, x)
		clearOld(p + ".new")
		if err := os.Rename(p, p+".new"); err != nil {
			return err
		}
		if err := os.Rename(p+".old", p); err != nil {
			_ = os.Rename(p+".new", p)
			return err
		}
		_ = os.Rename(p+".new", p+".old") // roll forward again with another rollback
	}
	return nil
}
