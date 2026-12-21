package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/agentv-dev/agentv-shield/daemon"
	"github.com/agentv-dev/agentv-shield/daemon/client"
)

// ide-bridge connects an IDE extension to agentvd without giving it the
// admin token. It speaks newline-delimited JSON on stdin/stdout:
//
//	in:  {"id":1,"get":"/v1/events?workspace=..."}
//	out: {"id":1,"status":200,"data":<json>}  or  {"id":1,"error":"..."}
//	out: {"type":"hello","version":"...","tray":"<path or empty>"}
//	out: {"type":"connected"} / {"type":"disconnected","error":"..."}
//	out: {"type":"stream","msg":<message from /v1/stream>}
//
// Only read-only endpoints are reachable, and the stream is joined as a
// viewer, so the IDE can never answer a Pause prompt or change settings
// (D-026, D-037). The bridge exits when stdin closes.

// bridgePaths are the endpoints an IDE may read.
var bridgePaths = []string{"/v1/status", "/v1/events", "/v1/sessions", "/v1/pending", "/v1/rules"}

// bridgeAllowed reports whether p is one of bridgePaths, optionally
// followed by a query string.
func bridgeAllowed(p string) bool {
	path, _, _ := strings.Cut(p, "?")
	if strings.ContainsAny(path, "\\%") || strings.Contains(path, "..") {
		return false
	}
	for _, a := range bridgePaths {
		if path == a {
			return true
		}
	}
	return false
}

type bridgeOut struct {
	mu  sync.Mutex
	enc *json.Encoder
}

func (o *bridgeOut) send(v any) {
	o.mu.Lock()
	defer o.mu.Unlock()
	_ = o.enc.Encode(v)
}

func cmdIDEBridge() error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := &bridgeOut{enc: json.NewEncoder(os.Stdout)}
	out.enc.SetEscapeHTML(false)
	out.send(map[string]any{"type": "hello", "version": daemon.Version, "tray": trayPath()})

	var (
		mu sync.Mutex
		c  *client.Client
	)
	getClient := func() (*client.Client, error) {
		mu.Lock()
		defer mu.Unlock()
		if c != nil {
			return c, nil
		}
		nc, err := client.New(dataDir())
		if err != nil {
			return nil, err
		}
		c = nc
		return c, nil
	}

	go bridgeStream(ctx, out, getClient)

	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 8<<10), 64<<10)
	sem := make(chan struct{}, 4) // at most 4 requests in flight
	var inflight sync.WaitGroup
	for in.Scan() {
		var req struct {
			ID  int64  `json:"id"`
			Get string `json:"get"`
		}
		if json.Unmarshal(in.Bytes(), &req) != nil || req.ID == 0 {
			continue
		}
		if !bridgeAllowed(req.Get) {
			out.send(map[string]any{"id": req.ID, "error": "not allowed: " + req.Get})
			continue
		}
		sem <- struct{}{}
		inflight.Add(1)
		go func(id int64, path string) {
			defer func() { <-sem; inflight.Done() }()
			cl, err := getClient()
			if err != nil {
				out.send(map[string]any{"id": id, "error": err.Error()})
				return
			}
			rctx, rcancel := context.WithTimeout(ctx, 15*time.Second)
			defer rcancel()
			status, body, err := cl.GetRaw(rctx, path)
			switch {
			case err != nil:
				out.send(map[string]any{"id": id, "error": "agentvd is not reachable: " + err.Error()})
			case status != 200 || !json.Valid(body):
				out.send(map[string]any{"id": id, "status": status, "error": strings.TrimSpace(string(body))})
			default:
				out.send(map[string]any{"id": id, "status": status, "data": json.RawMessage(body)})
			}
		}(req.ID, req.Get)
	}
	// stdin closed: the IDE went away. Answer what was already asked.
	done := make(chan struct{})
	go func() { inflight.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}
	return nil
}

// bridgeStream keeps a viewer subscription open, reconnecting with backoff.
func bridgeStream(ctx context.Context, out *bridgeOut, getClient func() (*client.Client, error)) {
	backoff := time.Second
	for ctx.Err() == nil {
		cl, err := getClient()
		if err == nil {
			connected := false
			err = cl.Stream(ctx, func(line []byte) {
				if !connected {
					connected = true
					backoff = time.Second
					out.send(map[string]any{"type": "connected"})
				}
				if json.Valid(line) {
					out.send(map[string]any{"type": "stream", "msg": json.RawMessage(append([]byte(nil), line...))})
				}
			})
		}
		if ctx.Err() != nil {
			return
		}
		msg := "stream ended"
		if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
			msg = err.Error()
		}
		out.send(map[string]any{"type": "disconnected", "error": msg, "retry_ms": backoff.Milliseconds()})
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff < 10*time.Second {
			backoff *= 2
		}
	}
}

// trayPath returns the tray app installed next to this binary, if any.
func trayPath() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	name := "agentv-tray"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	p := filepath.Join(filepath.Dir(exe), name)
	if _, err := os.Stat(p); err != nil {
		return ""
	}
	return p
}
