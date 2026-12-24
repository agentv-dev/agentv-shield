package gateway

import (
	"bufio"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestWebSocketPassesThrough(t *testing.T) {
	h := newHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "websocket" {
			http.Error(w, "upgrade required", http.StatusUpgradeRequired)
			return
		}
		c, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		line, _ := brw.ReadString('\n')
		_, _ = io.WriteString(c, "echo "+line)
	}))
	dial := func(path string) *http.Response {
		req, _ := http.NewRequest("GET", "https://api.openai.com"+path, nil)
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")
		resp, err := h.client(true).Transport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	resp := dial("/v1/realtime")
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status %d", resp.StatusCode)
	}
	ws := resp.Body.(io.ReadWriteCloser)
	_, _ = io.WriteString(ws, "hello\n")
	if got, _ := bufio.NewReader(ws).ReadString('\n'); got != "echo hello\n" {
		t.Errorf("got %q", got)
	}
	ws.Close()
	if r := h.next(t); r.BytesUp != 6 || r.BytesDown != 11 || !strings.Contains(r.MetadataReason, "WebSocket") {
		t.Errorf("record %+v", r)
	}
	// Model calls are asked to use HTTPS, where they can be checked.
	if resp := dial("/v1/responses"); resp.StatusCode != http.StatusUpgradeRequired {
		t.Errorf("responses: status %d", resp.StatusCode)
	}
}
