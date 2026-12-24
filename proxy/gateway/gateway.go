// Package gateway is AgentV Shield's local HTTP(S) forward proxy.
//
// Agents opt in through standard proxy settings (HTTPS_PROXY). For hosts the
// local CA may sign for (LLM providers by default) the gateway terminates TLS,
// forwards each request upstream, and tee-parses the response: bytes are
// written and flushed to the client before they are parsed, so parsing never
// delays a chunk. Everything else is tunnelled untouched and recorded as
// metadata (host, byte counts, timing).
//
// If a client rejects our certificate (pinning, or the CA is not trusted)
// the host is remembered and later connections are tunnelled (metadata only).
//
// The gateway never blocks traffic in this version: rules run after the
// request has been forwarded (Watch mode). Enforcement needs the Pause UI (M3).
package gateway

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/agentv-dev/agentv-shield/internal/hrtime"
	"github.com/agentv-dev/agentv-shield/proxy/ca"
	"github.com/agentv-dev/agentv-shield/proxy/llm"
)

const (
	// MaxBody is how much of a request body is buffered for parsing and
	// scanning; larger bodies stream through with only this prefix seen.
	MaxBody = 16 << 20
	// BufferBudget caps request bytes buffered across all requests at once,
	// so concurrent large requests cannot push the daemon's memory up
	// without bound. Over budget, bodies still stream; they are recorded as
	// truncated (only the part already buffered is scanned).
	BufferBudget = 64 << 20
	// ScanWindow bounds the text handed to the secret scanner. LLM requests
	// resend the whole conversation, so the newest content is at the end:
	// we scan the head (system prompt, tools) and the tail.
	ScanWindow = 256 << 10
	scanHead   = 16 << 10
	pinTTL     = 10 * time.Minute
	bufSize    = 32 << 10
)

// Record is one observed request or tunnel.
type Record struct {
	Kind      string // llm | http | tunnel
	Agent     string // from the proxy credentials' username, if any
	Session   string // from the proxy credentials' password, if it is an AgentV Shield session id
	Host      string // hostname, no port
	Port      string
	Method    string
	Path      string // path only; query strings are dropped (may carry keys)
	Status    int
	Inspected bool
	// MetadataReason says why only metadata was captured (tunnel records).
	MetadataReason string
	TLSFailed      bool
	BytesUp        int64
	BytesDown      int64
	Start          time.Time
	TTFB           time.Duration // request fully received -> first byte to client
	Duration       time.Duration
	OverheadMS     float64 // time the gateway itself added on the request and first-byte paths
	Truncated      bool    // request body larger than MaxBody
	Endpoint       llm.Endpoint
	Req            llm.Request
	Res            llm.Result
	Cost           llm.Cost
	// Scan is request text to scan for secrets. It is never stored.
	Scan string
	// QueryKeys lists query parameter names (values dropped).
	QueryKeys []string
	Err       string

	rawBody []byte
	rawEnc  string
	release func()
}

// budget is the shared buffer allowance (see BufferBudget).
var budget = func() *atomic.Int64 { var a atomic.Int64; a.Store(BufferBudget); return &a }()

// Gateway is an http.Handler implementing a forward proxy.
type Gateway struct {
	CA *ca.Authority
	// Inspect decides whether to terminate TLS for host. Default: hosts the
	// CA may sign for.
	Inspect func(host string) bool
	// OnRecord receives every record, on its own goroutine.
	OnRecord func(*Record)
	// Transport performs upstream requests. It must not use a proxy.
	Transport http.RoundTripper
	// Dial opens tunnels.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)

	pinned  sync.Map // host -> time.Time
	active  atomic.Int64
	served  atomic.Int64
	tunnels atomic.Int64
}

// New returns a gateway with production defaults.
func New(authority *ca.Authority, onRecord func(*Record)) *Gateway {
	d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	return &Gateway{
		CA:       authority,
		OnRecord: onRecord,
		Dial:     d.DialContext,
		Transport: &http.Transport{
			Proxy:                 nil, // never loop through ourselves or another env proxy
			DialContext:           d.DialContext,
			ForceAttemptHTTP2:     true,
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:   10 * time.Second,
			MaxIdleConns:          64,
			MaxIdleConnsPerHost:   8,
			IdleConnTimeout:       90 * time.Second,
			ExpectContinueTimeout: time.Second,
			DisableCompression:    true, // pass bytes through as the client asked
			WriteBufferSize:       64 << 10,
			ReadBufferSize:        64 << 10,
		},
	}
}

// Stats for status reporting.
func (g *Gateway) Stats() (active, inspected, tunnels int64) {
	return g.active.Load(), g.served.Load(), g.tunnels.Load()
}

func (g *Gateway) inspect(host string) bool {
	if g.CA == nil || !g.CA.Permits(host) {
		return false
	}
	if t, ok := g.pinned.Load(host); ok && time.Since(t.(time.Time)) < pinTTL {
		return false
	}
	if g.Inspect != nil {
		return g.Inspect(host)
	}
	return true
}

func (g *Gateway) emit(r *Record) {
	if g.OnRecord != nil {
		go func() {
			defer recoverLog("record handler", r.Host)
			g.OnRecord(r)
		}()
	}
}

// recoverLog keeps a bug in parsing or recording one request from taking
// the whole daemon down.
func recoverLog(what, host string) {
	if v := recover(); v != nil {
		slog.Error("gateway: recovered from panic", "in", what, "host", host, "panic", v)
	}
}

var agentRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$`)

// runSessionRe matches the session ids `agentv run` creates.
var runSessionRe = regexp.MustCompile(`^run-[0-9a-f]{32}$`)

// ident labels a client's traffic (see credsFrom).
type ident struct{ agent, session string }

// identFrom reads the agent name and run session from Proxy-Authorization
// (Basic user:pass). HTTPS_PROXY=http://claude-code@127.0.0.1:47822
// attributes traffic.
func identFrom(h http.Header) ident {
	a, s := credsFrom(h)
	return ident{a, s}
}

// credsFrom returns the agent name (username) and, when `agentv run`
// set it, the session id (password). Neither is a secret: they only label
// traffic, and a process can claim any label (D-020).
func credsFrom(h http.Header) (agent, session string) {
	v := h.Get("Proxy-Authorization")
	if !strings.HasPrefix(v, "Basic ") {
		return "", ""
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(v, "Basic "))
	if err != nil {
		return "", ""
	}
	user, pass, _ := strings.Cut(string(b), ":")
	if runSessionRe.MatchString(pass) {
		session = pass
	}
	if !agentRe.MatchString(user) {
		return "", session
	}
	return strings.ToLower(user), session
}

// ServeHTTP implements the forward proxy.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Browsers must not be able to drive the proxy (DNS rebinding, CSRF).
	if r.Header.Get("Origin") != "" || r.Header.Get("Sec-Fetch-Site") != "" || r.Header.Get("Sec-Fetch-Mode") != "" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	switch {
	case r.Method == http.MethodConnect:
		g.connect(w, r)
	case r.URL.IsAbs() && r.URL.Scheme == "http":
		host := r.URL.Host
		g.serveUpstream(w, r, "http", host, identFrom(r.Header))
	case r.URL.Path == "/healthz" && !r.URL.IsAbs():
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "ok\n")
	default:
		http.Error(w, "AgentV Shield gateway: this is a forward proxy", http.StatusBadRequest)
	}
}

func (g *Gateway) connect(w http.ResponseWriter, r *http.Request) {
	hostport := r.Host
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		host, port = hostport, "443"
		hostport = net.JoinHostPort(host, port)
	}
	id := identFrom(r.Header)
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	g.active.Add(1)
	defer g.active.Add(-1)
	// Bytes the client sent eagerly after CONNECT are already buffered.
	var client net.Conn = conn
	if n := brw.Reader.Buffered(); n > 0 {
		pre, _ := brw.Reader.Peek(n)
		client = &prefixConn{Conn: conn, r: io.MultiReader(bytes.NewReader(append([]byte(nil), pre...)), conn)}
	}
	if _, err := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		conn.Close()
		return
	}
	if port == "443" && g.inspect(strings.ToLower(host)) {
		g.mitm(client, strings.ToLower(host), id)
		return
	}
	reason := "not an inspected host"
	if port != "443" {
		reason = "non-TLS port " + port
	} else if t, ok := g.pinned.Load(strings.ToLower(host)); ok && time.Since(t.(time.Time)) < pinTTL {
		reason = "client rejected the inspection certificate (pinning or CA not trusted)"
	}
	g.tunnel(client, hostport, host, port, id, reason, false)
}

func (g *Gateway) tunnel(client net.Conn, hostport, host, port string, id ident, reason string, tlsFailed bool) {
	g.tunnels.Add(1)
	rec := &Record{Kind: "tunnel", Agent: id.agent, Session: id.session, Host: strings.ToLower(host), Port: port, Start: time.Now(), MetadataReason: reason, TLSFailed: tlsFailed}
	defer client.Close()
	up, err := g.Dial(context.Background(), "tcp", hostport)
	if err != nil {
		rec.Err = err.Error()
		rec.Duration = time.Since(rec.Start)
		g.emit(rec)
		return
	}
	defer up.Close()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		n, _ := io.Copy(up, client)
		rec.BytesUp = n
		if tc, ok := up.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	n, _ := io.Copy(client, up)
	rec.BytesDown = n
	_ = client.SetDeadline(time.Now()) // unblock the upload copy
	wg.Wait()
	rec.Duration = time.Since(rec.Start)
	g.emit(rec)
}

func (g *Gateway) mitm(client net.Conn, host string, id ident) {
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			name := host
			if hello.ServerName != "" && strings.EqualFold(hello.ServerName, host) {
				name = strings.ToLower(hello.ServerName)
			}
			return g.CA.Leaf(name)
		},
	}
	tc := tls.Server(client, cfg)
	_ = tc.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tc.Handshake(); err != nil {
		// The client did not accept our certificate. Remember it and let
		// the client's retry go through a plain tunnel.
		g.pinned.Store(host, time.Now())
		slog.Info("tls inspection refused by client; tunnelling this host for 10 minutes", "host", host, "err", err)
		g.emit(&Record{Kind: "tunnel", Agent: id.agent, Session: id.session, Host: host, Port: "443", Start: time.Now(), TLSFailed: true,
			MetadataReason: "client rejected the inspection certificate (pinning or CA not trusted)", Err: err.Error()})
		client.Close()
		return
	}
	_ = tc.SetDeadline(time.Time{})
	ln := newOneConnListener(tc)
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			a := id
			if a.agent == "" {
				a = identFrom(r.Header)
			}
			g.serveUpstream(w, r, "https", host, a)
		}),
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
		ErrorLog:          nil,
	}
	_ = srv.Serve(ln)
}

var hopHeaders = []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"}

func stripHop(h http.Header) {
	for _, f := range h.Values("Connection") {
		for _, k := range strings.Split(f, ",") {
			h.Del(strings.TrimSpace(k))
		}
	}
	for _, k := range hopHeaders {
		h.Del(k)
	}
}

func (g *Gateway) serveUpstream(w http.ResponseWriter, r *http.Request, scheme, hostport string, id ident) {
	g.served.Add(1)
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		host, port = hostport, map[string]string{"https": "443", "http": "80"}[scheme]
	}
	host = strings.ToLower(host)
	// A provider may answer before the prompt has finished uploading. By
	// default an HTTP/1 server then swallows the rest of the request itself,
	// racing the upload to the provider and cutting the exchange short.
	_ = http.NewResponseController(w).EnableFullDuplex()
	hrStart := hrtime.Now()
	rec := &Record{Kind: "http", Agent: id.agent, Session: id.session, Host: host, Port: port, Method: r.Method, Path: r.URL.Path, Inspected: true, Start: time.Now()}
	for k := range r.URL.Query() {
		if len(rec.QueryKeys) < 32 {
			rec.QueryKeys = append(rec.QueryKeys, k)
		}
	}
	ep, isLLM := llm.Detect(hostport, r.URL.Path)
	if isLLM {
		rec.Kind, rec.Endpoint = "llm", ep
	}

	upgrade := upgradeType(r.Header)
	if upgrade != "" && isLLM && ep.API == llm.APIOpenAIResponses {
		// Agents that try a WebSocket for model calls fall back to plain
		// HTTPS on this answer, where tokens, cost and secrets can be seen.
		http.Error(w, "AgentV Shield gateway: use HTTPS for this endpoint", http.StatusUpgradeRequired)
		return
	}

	// 1. Stream the request body upstream, keeping a bounded copy for
	// parsing and scanning (Watch mode: nothing waits on the scan).
	tee := &teeBody{r: r.Body, max: MaxBody}
	tBody := hrtime.Now()

	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.URL.Scheme, out.URL.Host = scheme, hostport
	if scheme == "https" && port == "443" {
		out.URL.Host = host
	}
	out.Host = r.Host
	stripHop(out.Header)
	if upgrade != "" {
		out.Header.Set("Connection", "Upgrade")
		out.Header.Set("Upgrade", upgrade)
	}
	if isLLM {
		// Identity encoding lets us parse the response; every client must
		// accept an unencoded response.
		out.Header.Del("Accept-Encoding")
	}
	if r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 {
		out.Body = http.NoBody
	} else {
		out.Body = tee
		out.ContentLength = r.ContentLength
	}

	tSend := hrtime.Now()
	resp, err := g.Transport.RoundTrip(out)
	// Request parsing and scanning happen after the exchange, off the
	// response path (see finish).
	rec.rawEnc = r.Header.Get("Content-Encoding")
	if err != nil {
		rec.Err = err.Error()
		rec.Status = http.StatusBadGateway
		if r.Context().Err() != nil {
			// The agent hung up before the upstream answered (e.g. it
			// exited): nothing was returned to it, so record no status.
			rec.Status, rec.Err = 0, "client closed the request before the upstream responded"
		}
		rec.Duration = time.Since(rec.Start)
		rec.rawBody, rec.BytesUp, rec.Truncated, rec.release = tee.snapshot()
		http.Error(w, "AgentV Shield gateway: upstream error: "+err.Error(), http.StatusBadGateway)
		g.finish(rec)
		return
	}
	defer resp.Body.Close()
	rec.Status = resp.StatusCode
	if resp.StatusCode == http.StatusSwitchingProtocols {
		g.splice(w, resp, rec)
		return
	}
	hdr := w.Header()
	for k, v := range resp.Header {
		hdr[k] = append([]string(nil), v...)
	}
	stripHop(hdr)
	w.WriteHeader(resp.StatusCode)
	flusher, _ := w.(http.Flusher)
	if flusher != nil {
		flusher.Flush()
	}

	var parser *llm.Parser
	if isLLM {
		parser = llm.NewParser(ep, resp.Header.Get("Content-Type"))
	}
	buf := make([]byte, bufSize)
	first := true
	var overheadFirst time.Duration
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			tRead := hrtime.Now()
			if _, werr := w.Write(buf[:n]); werr != nil {
				rec.Err = "client went away: " + werr.Error()
				break
			}
			if flusher != nil {
				flusher.Flush()
			}
			if first {
				first = false
				rec.TTFB = hrtime.Now().Sub(hrStart)
				overheadFirst = hrtime.Now().Sub(tRead)
			}
			rec.BytesDown += int64(n)
			if parser != nil {
				feed(parser, buf[:n], host) // after the bytes are on their way to the client
			}
		}
		if rerr != nil {
			if !errors.Is(rerr, io.EOF) {
				rec.Err = "upstream read: " + rerr.Error()
			}
			break
		}
	}
	rec.Duration = hrtime.Now().Sub(hrStart)
	rec.rawBody, rec.BytesUp, rec.Truncated, rec.release = tee.snapshot()
	rec.OverheadMS = float64((tSend.Sub(tBody) + overheadFirst).Microseconds()) / 1000
	if parser != nil {
		func() {
			defer recoverLog("response parser close", host)
			rec.Res = parser.Close()
		}()
	}
	g.finish(rec)
}

// upgradeType returns the protocol a request asks to switch to, if any.
func upgradeType(h http.Header) string {
	for _, f := range h.Values("Connection") {
		for _, k := range strings.Split(f, ",") {
			if strings.EqualFold(strings.TrimSpace(k), "upgrade") {
				return h.Get("Upgrade")
			}
		}
	}
	return ""
}

// splice joins client and provider after a protocol switch (WebSocket). The
// content passes through unread; the record says so.
func (g *Gateway) splice(w http.ResponseWriter, resp *http.Response, rec *Record) {
	rec.Kind, rec.Inspected, rec.MetadataReason = "tunnel", false, "WebSocket: content is not inspected"
	defer func() {
		rec.Duration = time.Since(rec.Start)
		g.emit(rec)
	}()
	up, ok := resp.Body.(io.ReadWriteCloser)
	hj, ok2 := w.(http.Hijacker)
	if !ok || !ok2 {
		rec.Err = "connection cannot be switched"
		http.Error(w, "AgentV Shield gateway: cannot switch protocols", http.StatusBadGateway)
		return
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		rec.Err = err.Error()
		return
	}
	defer conn.Close()
	resp.Body = nil
	if err := resp.Write(brw); err != nil {
		rec.Err = err.Error()
		return
	}
	if err := brw.Flush(); err != nil {
		rec.Err = err.Error()
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		rec.BytesUp, _ = io.Copy(up, brw)
		up.Close()
	}()
	rec.BytesDown, _ = io.Copy(conn, up)
	conn.Close()
	<-done
}

// feed passes response bytes to the parser; a parser bug disables parsing
// for this response instead of breaking the client's stream.
func feed(p *llm.Parser, b []byte, host string) {
	defer recoverLog("response parser", host)
	p.Feed(b)
}

// finish parses the request, prices the call and emits the record, on a
// separate goroutine so none of it delays the client.
func (g *Gateway) finish(rec *Record) {
	if g.OnRecord == nil {
		if rec.release != nil {
			rec.release()
		}
		return
	}
	go func() {
		defer recoverLog("request parser", rec.Host)
		if rec.release != nil {
			defer rec.release()
		}
		plain := decodeBody(rec.rawBody, rec.rawEnc)
		rec.rawBody = nil
		if rec.Kind == "llm" {
			rec.Req = llm.ParseRequest(rec.Endpoint, plain)
			model := rec.Res.Model
			if model == "" {
				model = rec.Req.Model
			}
			if rec.Res.HaveUsage && rec.Endpoint.API != llm.APIAnthropicCount {
				rec.Cost = llm.PriceCall(rec.Endpoint.Provider, model, rec.Res.Usage)
			}
		}
		rec.Scan = scanWindow(plain)
		g.OnRecord(rec)
	}()
}

// decodeBody returns a decoded copy of a request body for parsing.
func decodeBody(b []byte, enc string) []byte {
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "gzip":
		zr, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			return nil
		}
		out, _ := io.ReadAll(io.LimitReader(zr, MaxBody))
		return out
	case "deflate":
		out, _ := io.ReadAll(io.LimitReader(flate.NewReader(bytes.NewReader(b)), MaxBody))
		return out
	case "", "identity":
		return b
	}
	return nil // unknown encoding: no parsing, no scanning
}

func scanWindow(b []byte) string {
	if len(b) <= ScanWindow {
		return string(b)
	}
	tail := ScanWindow - scanHead
	return string(b[:scanHead]) + "\n" + string(b[len(b)-tail:])
}

// teeBody passes a request body through and keeps the first max bytes,
// within the shared buffer budget.
type teeBody struct {
	r         io.Reader
	max       int
	mu        sync.Mutex
	buf       bytes.Buffer
	n         int64
	truncated bool
	frozen    bool  // after snapshot: pass bytes through, keep nothing
	reserved  int64 // bytes taken from the budget
}

func (t *teeBody) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	if n > 0 {
		t.mu.Lock()
		t.n += int64(n)
		if !t.frozen {
			take := n
			if room := t.max - t.buf.Len(); take > room {
				take = room
			}
			if take > 0 {
				take = int(reserve(int64(take)))
			}
			if take > 0 {
				t.reserved += int64(take)
				t.buf.Write(p[:take])
			}
			if take < n {
				t.truncated = true
			}
		}
		t.mu.Unlock()
	}
	return n, err
}

func (t *teeBody) Close() error { return nil }

// reserve takes up to want bytes from the shared budget and returns how
// many it got.
func reserve(want int64) int64 {
	for {
		avail := budget.Load()
		if avail <= 0 {
			return 0
		}
		take := min(want, avail)
		if budget.CompareAndSwap(avail, avail-take) {
			return take
		}
	}
}

// snapshot hands over the buffered bytes (no copy) and a func that returns
// their share of the budget once they are no longer needed.
func (t *teeBody) snapshot() ([]byte, int64, bool, func()) {
	t.mu.Lock()
	defer t.mu.Unlock()
	b := t.buf.Bytes()
	t.buf = bytes.Buffer{}
	t.frozen = true
	res := t.reserved
	t.reserved = 0
	var once sync.Once
	return b, t.n, t.truncated, func() { once.Do(func() { budget.Add(res) }) }
}

// prefixConn replays bytes already buffered by the HTTP server.
type prefixConn struct {
	net.Conn
	r io.Reader
}

func (c *prefixConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// oneConnListener hands one connection to an http.Server and then blocks
// until that connection is closed, so Serve returns when it ends.
type oneConnListener struct {
	conn net.Conn
	once sync.Once
	done chan struct{}
}

func newOneConnListener(c net.Conn) *oneConnListener {
	l := &oneConnListener{done: make(chan struct{})}
	l.conn = &notifyConn{Conn: c, closed: l.done}
	return l
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	var c net.Conn
	l.once.Do(func() { c = l.conn })
	if c != nil {
		return c, nil
	}
	<-l.done
	return nil, net.ErrClosed
}

func (l *oneConnListener) Close() error   { return nil }
func (l *oneConnListener) Addr() net.Addr { return l.conn.LocalAddr() }

type notifyConn struct {
	net.Conn
	closed chan struct{}
	once   sync.Once
}

func (c *notifyConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.closed) })
	return err
}
