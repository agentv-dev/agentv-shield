package gateway

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/agentv-dev/agentv-shield/internal/hrtime"
	"github.com/agentv-dev/agentv-shield/proxy/ca"
	"github.com/agentv-dev/agentv-shield/proxy/llm"
)

type harness struct {
	gw       *Gateway
	proxyURL *url.URL
	caPool   *x509.CertPool
	recs     chan *Record
	upstream *httptest.Server
}

// newHarness starts an upstream TLS server and a gateway whose upstream
// dialer sends every host to that server.
func newHarness(t *testing.T, handler http.Handler) *harness {
	t.Helper()
	up := httptest.NewTLSServer(handler)
	t.Cleanup(up.Close)
	authority, err := ca.Create(t.TempDir(), bytes.Repeat([]byte{1}, 32), ca.DefaultPermitted)
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{upstream: up, recs: make(chan *Record, 64)}
	gw := New(authority, func(r *Record) { h.recs <- r })
	upAddr := up.Listener.Addr().String()
	dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, upAddr)
	}
	gw.Dial = dial
	gw.Transport = &http.Transport{Proxy: nil, DialContext: dial, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DisableCompression: true, WriteBufferSize: 64 << 10, ReadBufferSize: 64 << 10}
	h.gw = gw
	srv := httptest.NewServer(gw)
	t.Cleanup(srv.Close)
	h.proxyURL, _ = url.Parse(srv.URL)
	h.proxyURL.User = url.User("test-agent")
	h.caPool = x509.NewCertPool()
	h.caPool.AddCert(authority.Cert)
	return h
}

func (h *harness) client(trustCA bool) *http.Client {
	cfg := &tls.Config{RootCAs: h.caPool}
	if !trustCA {
		cfg = &tls.Config{RootCAs: x509.NewCertPool()}
	}
	return &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(h.proxyURL), TLSClientConfig: cfg}, Timeout: 10 * time.Second}
}

func (h *harness) next(t *testing.T) *Record {
	t.Helper()
	select {
	case r := <-h.recs:
		return r
	case <-time.After(5 * time.Second):
		t.Fatal("no record")
	}
	return nil
}

func sse(t *testing.T, name string) []byte {
	b, err := os.ReadFile("../llm/testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestAnthropicStreamThroughGateway(t *testing.T) {
	body := sse(t, "anthropic_stream.sse")
	var gotAuth, gotAE string
	h := newHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth, gotAE = r.Header.Get("X-Api-Key"), r.Header.Get("Accept-Encoding")
		if r.Header.Get("Proxy-Authorization") != "" {
			t.Error("proxy credentials leaked upstream")
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write(body)
	}))
	secret := "sk-ant-api03-" + strings.Repeat("Ab3xQ9", 15) + "AA"
	reqBody := `{"model":"claude-opus-5-5","stream":true,"max_tokens":1024,"messages":[{"role":"user","content":"my key is ` + secret + `"}],"tools":[{"name":"Bash"}]}`
	req, _ := http.NewRequest("POST", "https://api.anthropic.com/v1/messages?beta=true", strings.NewReader(reqBody))
	req.Header.Set("X-Api-Key", "test-key")
	req.Header.Set("Accept-Encoding", "br, gzip")
	resp, err := h.client(true).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !bytes.Equal(got, body) {
		t.Fatal("response bytes were altered by the gateway")
	}
	if gotAuth != "test-key" || gotAE != "" {
		t.Fatalf("upstream headers: key=%q accept-encoding=%q", gotAuth, gotAE)
	}
	r := h.next(t)
	if r.Kind != "llm" || r.Agent != "test-agent" || r.Host != "api.anthropic.com" || r.Path != "/v1/messages" || r.Status != 200 {
		t.Fatalf("record: %+v", r)
	}
	if r.Req.Model != "claude-opus-5-5" || !r.Req.Stream || r.Res.Usage.Output != 89 || r.Res.Usage.CacheRead != 10000 || !r.Cost.Known || r.Cost.USD <= 0 {
		t.Fatalf("parse/cost: req=%+v res=%+v cost=%+v", r.Req, r.Res, r.Cost)
	}
	if !strings.Contains(r.Scan, secret) {
		t.Fatal("request text was not handed to the secret scanner")
	}
	if len(r.QueryKeys) != 1 || r.QueryKeys[0] != "beta" {
		t.Fatalf("query keys: %v", r.QueryKeys)
	}
}

// The gateway must forward each event as it arrives, not buffer the stream.
func TestStreamingIsNotBuffered(t *testing.T) {
	release := make(chan struct{})
	h := newHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-haiku-5-5\",\"usage\":{\"input_tokens\":5,\"output_tokens\":1}}}\n\n")
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-time.After(5 * time.Second):
		}
		_, _ = io.WriteString(w, "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":7}}\n\n")
	}))
	req, _ := http.NewRequest("POST", "https://api.anthropic.com/v1/messages", strings.NewReader(`{"model":"claude-haiku-5-5","stream":true}`))
	resp, err := h.client(true).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(resp.Body)
	line, err := br.ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "event: message_start") {
		t.Fatalf("first event not delivered before upstream finished: %q %v", line, err)
	}
	close(release)
	rest, rerr := io.ReadAll(br)
	resp.Body.Close()
	if rerr != nil || !strings.Contains(string(rest), "message_delta") {
		r := h.next(t)
		t.Fatalf("client did not get the final event: %q %v; gateway err=%q bytesDown=%d", rest, rerr, r.Err, r.BytesDown)
	}
	r := h.next(t)
	if r.Res.Usage.Output != 7 || r.Res.StopReason != "end_turn" {
		t.Fatalf("final event not parsed: err=%q bytesDown=%d res=%+v", r.Err, r.BytesDown, r.Res)
	}
}

// A client that does not trust our CA fails once; the host is then tunnelled.
func TestPinnedClientFallsBackToTunnel(t *testing.T) {
	h := newHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "{}") }))
	req, _ := http.NewRequest("GET", "https://api.openai.com/v1/models", nil)
	if _, err := h.client(false).Do(req); err == nil {
		t.Fatal("expected a certificate error for a client that does not trust the CA")
	}
	if r := h.next(t); !r.TLSFailed || r.Kind != "tunnel" {
		t.Fatalf("%+v", r)
	}
	// Second attempt: tunnelled straight to upstream (the test client accepts the upstream cert).
	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(h.proxyURL), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	resp, err := c.Get("https://api.openai.com/v1/models")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	c.CloseIdleConnections()
	r := h.next(t)
	if r.Kind != "tunnel" || !strings.Contains(r.MetadataReason, "rejected") || r.BytesUp == 0 || r.BytesDown == 0 {
		t.Fatalf("%+v", r)
	}
}

func TestNonInspectedHostIsTunnelled(t *testing.T) {
	h := newHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_, _ = w.Write(b)
	}))
	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(h.proxyURL), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	payload := strings.Repeat("x", 100000)
	resp, err := c.Post("https://upload.example.net/put", "text/plain", strings.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	c.CloseIdleConnections()
	r := h.next(t)
	if r.Kind != "tunnel" || r.Host != "upload.example.net" || r.Inspected || r.BytesUp < 100000 || r.Agent != "test-agent" {
		t.Fatalf("%+v", r)
	}
}

func TestBrowserRequestsRejected(t *testing.T) {
	h := newHarness(t, http.NotFoundHandler())
	req, _ := http.NewRequest("GET", h.proxyURL.Scheme+"://"+h.proxyURL.Host+"/healthz", nil)
	req.Header.Set("Origin", "https://evil.example")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status %d", resp.StatusCode)
	}
	resp, _ = http.Get(h.proxyURL.Scheme + "://" + h.proxyURL.Host + "/x")
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("origin-form request status %d", resp.StatusCode)
	}
}

func TestGzipRequestBodyIsScanned(t *testing.T) {
	h := newHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"type":"message","model":"claude-sonnet-5-5","usage":{"input_tokens":3,"output_tokens":4}}`)
	}))
	var zb bytes.Buffer
	zw := newGzip(&zb)
	_, _ = io.WriteString(zw, `{"model":"claude-sonnet-5-5","messages":[{"role":"user","content":"AKIAIOSFODNN7EXAMPLQ"}]}`)
	zw.Close()
	req, _ := http.NewRequest("POST", "https://api.anthropic.com/v1/messages", &zb)
	req.Header.Set("Content-Encoding", "gzip")
	resp, err := h.client(true).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	r := h.next(t)
	if !strings.Contains(r.Scan, "AKIAIOSFODNN7EXAMPLQ") || r.Req.Messages != 1 || r.Res.Usage.Output != 4 {
		t.Fatalf("%+v", r)
	}
}

// TestTTFBOverhead measures what the gateway adds to time-to-first-byte on a
// warm (keep-alive) connection, against a direct TLS connection to the same
// upstream. Thresholds are loose here; scripts/bench.ps1 reports the numbers.
func TestTTFBOverhead(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	h := newHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-haiku-5-5\",\"usage\":{\"input_tokens\":5,\"output_tokens\":1}}}\n\n")
		w.(http.Flusher).Flush()
	}))
	go func() {
		for range h.recs {
		}
	}()
	reps := 2000 // ~80 KB, like an agent turn
	if os.Getenv("TTFB_SMALL") != "" {
		reps = 1
	}
	body := strings.Repeat(`{"role":"user","content":"hello world"},`, reps)
	payload := `{"model":"claude-haiku-5-5","stream":true,"messages":[` + strings.TrimSuffix(body, ",") + `]}`
	measure := func(c *http.Client, url string) []time.Duration {
		var out []time.Duration
		for i := 0; i < 60; i++ {
			req, _ := http.NewRequest("POST", url, strings.NewReader(payload))
			start := hrtime.Now()
			resp, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			br := bufio.NewReader(resp.Body)
			if _, err := br.ReadByte(); err != nil {
				t.Fatal(err)
			}
			d := hrtime.Now().Sub(start)
			io.Copy(io.Discard, br)
			resp.Body.Close()
			if i >= 10 { // warm-up
				out = append(out, d)
			}
		}
		sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
		return out
	}
	direct := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	d := measure(direct, h.upstream.URL+"/v1/messages")
	g := measure(h.client(true), "https://api.anthropic.com/v1/messages")
	p := func(x []time.Duration, q float64) time.Duration { return x[int(float64(len(x)-1)*q)] }
	t.Logf("TTFB direct p50=%v p95=%v | via gateway p50=%v p95=%v | added p50=%v", p(d, .5), p(d, .95), p(g, .5), p(g, .95), p(g, .5)-p(d, .5))
	if p(g, .5)-p(d, .5) > 25*time.Millisecond {
		t.Fatalf("gateway adds more than 25 ms to median TTFB")
	}
}

var _ = sync.Mutex{}
var _ = llm.APIAnthropic

func newGzip(w io.Writer) io.WriteCloser { return gzip.NewWriter(w) }

func TestBufferBudgetIsReturned(t *testing.T) {
	before := budget.Load()
	tb := &teeBody{r: strings.NewReader(strings.Repeat("x", 1000)), max: MaxBody}
	_, _ = io.ReadAll(tb)
	if budget.Load() != before-1000 {
		t.Fatalf("budget not reserved: %d", before-budget.Load())
	}
	b, n, trunc, release := tb.snapshot()
	if len(b) != 1000 || n != 1000 || trunc {
		t.Fatalf("snapshot: %d %d %v", len(b), n, trunc)
	}
	release()
	release() // idempotent
	if budget.Load() != before {
		t.Fatalf("budget not returned: %d", before-budget.Load())
	}
}

func TestBufferBudgetExhaustedStillStreams(t *testing.T) {
	saved := budget.Load()
	budget.Store(10)
	defer budget.Store(saved)
	tb := &teeBody{r: strings.NewReader(strings.Repeat("y", 100)), max: MaxBody}
	out, _ := io.ReadAll(tb)
	b, n, trunc, release := tb.snapshot()
	release()
	if len(out) != 100 || n != 100 || len(b) != 10 || !trunc {
		t.Fatalf("streamed %d, counted %d, kept %d, truncated %v", len(out), n, len(b), trunc)
	}
}
