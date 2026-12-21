// Package ingest sends events from AgentV Shield's own capture processes
// (`agentv run`, the MCP proxy) to the local daemon. Every call fails
// open: if the daemon is unreachable the caller proceeds, and the miss is
// counted so it can be reported.
package ingest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/agentv-dev/agentv-shield/daemon/config"
	"github.com/agentv-dev/agentv-shield/daemon/server"
)

// Client posts to the daemon's ingest endpoint.
type Client struct {
	url, token string
	http       *http.Client
	Missed     atomic.Int64
}

// Open reads the hook address and token from the user's config.
func Open(dataDir string) (*Client, error) {
	cfg, err := config.Load(dataDir)
	if err != nil {
		return nil, err
	}
	if cfg.HookAddr == "" || cfg.HookToken == "" {
		return nil, fmt.Errorf("daemon hook endpoint not configured")
	}
	return New("http://"+cfg.HookAddr+server.IngestPath, cfg.HookToken), nil
}

// New builds a client for url with token (tests).
func New(url, token string) *Client {
	return &Client{url: url, token: token, http: &http.Client{Transport: &http.Transport{
		Proxy: nil, MaxIdleConnsPerHost: 4, IdleConnTimeout: 60 * time.Second,
	}}}
}

// Send records r. For synchronous requests it waits up to timeout for the
// decision (a held action can wait for the user: pass the pause timeout).
func (c *Client) Send(r server.IngestRequest, timeout time.Duration) server.IngestResponse {
	proceed := server.IngestResponse{Decision: "proceed"}
	b, err := json.Marshal(r)
	if err != nil {
		return proceed
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "POST", c.url, bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	res, err := c.http.Do(req)
	if err != nil {
		c.Missed.Add(1)
		return proceed
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		c.Missed.Add(1)
		return proceed
	}
	var out server.IngestResponse
	if json.NewDecoder(res.Body).Decode(&out) != nil || out.Decision == "" {
		return proceed
	}
	return out
}
