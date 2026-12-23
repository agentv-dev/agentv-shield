// Package client talks to agentvd's admin API over the pipe/socket.
package client

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"syscall"
	"time"

	"github.com/agentv-dev/agentv-shield/daemon"
	"github.com/agentv-dev/agentv-shield/daemon/server"
)

type Client struct {
	http  *http.Client
	token string
}

func New(dataDir string) (*Client, error) {
	tok, _, err := daemon.AdminToken(dataDir)
	if err != nil {
		return nil, err
	}
	ep := server.AdminEndpoint(dataDir)
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return server.DialAdmin(ctx, ep)
	}}
	return &Client{http: &http.Client{Transport: tr, Timeout: 10 * time.Second}, token: tok}, nil
}

// ErrNotRunning means nothing answers on the admin endpoint.
var ErrNotRunning = errors.New("AgentV Shield is not running. Start it with: agentv start")

func unreachable(err error) error {
	var op *net.OpError
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) || (errors.As(err, &op) && op.Op == "dial" && !op.Timeout()) {
		return ErrNotRunning
	}
	return fmt.Errorf("AgentV Shield did not answer (`agentv doctor` may say why): %w", err)
}

// Get fetches path (with query) and decodes JSON into v.
func (c *Client) Get(path string, q url.Values, v any) error {
	u := "http://agentvd" + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, _ := http.NewRequest("GET", u, nil)
	req.Header.Set("X-AgentVShield-Admin", c.token)
	resp, err := c.http.Do(req)
	if err != nil {
		return unreachable(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("agentvd: %s: %s", resp.Status, b)
	}
	return json.NewDecoder(resp.Body).Decode(v)
}

// StatusError is an error reply from agentvd.
type StatusError struct {
	Code int
	Text string
}

func (e *StatusError) Error() string { return "agentvd: " + e.Text }

// Refused reports whether agentvd answered and refused the request, as
// opposed to not running.
func Refused(err error) bool {
	var se *StatusError
	return errors.As(err, &se) && se.Code == http.StatusForbidden
}

// Send performs a non-GET request with a JSON body and decodes the reply.
func (c *Client) Send(method, path string, body, v any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, _ := http.NewRequest(method, "http://agentvd"+path, bytes.NewReader(b))
	req.Header.Set("X-AgentVShield-Admin", c.token)
	req.Header.Set("X-AgentVShield-Client", "cli")
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return unreachable(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		m, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return &StatusError{Code: resp.StatusCode, Text: fmt.Sprintf("%s: %s", resp.Status, bytes.TrimSpace(m))}
	}
	if v == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(v)
}

// GetRaw fetches path (which may carry a query) and returns the status
// code and body (at most 16 MB) without decoding.
func (c *Client) GetRaw(ctx context.Context, path string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", "http://agentvd"+path, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("X-AgentVShield-Admin", c.token)
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	return resp.StatusCode, b, err
}

// Stream subscribes to the live event stream as a viewer (it can never
// answer Pause prompts) and calls fn with each raw NDJSON line until ctx
// ends or the connection drops.
func (c *Client) Stream(ctx context.Context, fn func(line []byte)) error {
	req, err := http.NewRequestWithContext(ctx, "GET", "http://agentvd/v1/stream", nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-AgentVShield-Admin", c.token)
	// The shared client has a 10 s timeout; a stream needs none (the
	// daemon pings every 15 s, and ctx ends it).
	hc := &http.Client{Transport: c.http.Transport}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		m, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return &StatusError{Code: resp.StatusCode, Text: fmt.Sprintf("%s: %s", resp.Status, bytes.TrimSpace(m))}
	}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		fn(sc.Bytes())
	}
	if err := sc.Err(); err != nil {
		return err
	}
	return io.ErrUnexpectedEOF
}
