package mcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// HTTP is a reverse proxy for one Streamable HTTP MCP server. It listens on
// loopback only and rejects browser-originated requests (Origin check, as
// the spec requires of servers), so a web page cannot drive it.
type HTTP struct {
	Cfg      Config
	Sender   Sender
	Upstream *url.URL
	Client   *http.Client
}

// MaxBody bounds one POSTed message.
const MaxBody = 32 << 20

// hop-by-hop headers are not forwarded.
var hop = map[string]bool{"Connection": true, "Keep-Alive": true, "Proxy-Authenticate": true, "Proxy-Authorization": true,
	"Te": true, "Trailer": true, "Transfer-Encoding": true, "Upgrade": true, "Host": true, "Content-Length": true}

func (h *HTTP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if o := r.Header.Get("Origin"); o != "" && !loopbackOrigin(o) {
		http.Error(w, "forbidden origin", http.StatusForbidden)
		return
	}
	var body []byte
	var m message
	var p pending
	tracked := false
	if r.Method == http.MethodPost {
		var err error
		body, err = io.ReadAll(io.LimitReader(r.Body, MaxBody+1))
		if err != nil || len(body) > MaxBody {
			http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
			return
		}
		if json.Unmarshal(body, &m) == nil && m.isRequest() {
			switch m.Method {
			case "tools/call":
				if reply := preCall(&h.Cfg, h.Sender, &m); reply != nil {
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write(reply)
					return
				}
				var cp callParams
				_ = json.Unmarshal(m.Params, &cp)
				p, tracked = pending{method: m.Method, tool: cp.Name, start: time.Now()}, true
			case "tools/list":
				p, tracked = pending{method: m.Method, start: time.Now()}, true
			}
		}
	}
	u := *h.Upstream
	u.RawQuery = r.URL.RawQuery
	up, err := http.NewRequestWithContext(r.Context(), r.Method, u.String(), bytes.NewReader(body))
	if err != nil {
		http.Error(w, "bad upstream request", http.StatusBadGateway)
		return
	}
	for k, vs := range r.Header {
		if !hop[http.CanonicalHeaderKey(k)] && !strings.EqualFold(k, "Origin") {
			up.Header[k] = vs
		}
	}
	res, err := h.Client.Do(up)
	if err != nil {
		http.Error(w, "upstream MCP server unreachable: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer res.Body.Close()
	for k, vs := range res.Header {
		if !hop[http.CanonicalHeaderKey(k)] {
			w.Header()[k] = vs
		}
	}
	w.WriteHeader(res.StatusCode)
	ct := res.Header.Get("Content-Type")
	switch {
	case strings.HasPrefix(ct, "text/event-stream"):
		h.relaySSE(w, res.Body, m.ID, p, tracked)
	default:
		var buf bytes.Buffer
		src := io.Reader(res.Body)
		if tracked {
			src = io.TeeReader(res.Body, &limitedBuffer{b: &buf, max: MaxBody})
		}
		_, _ = io.Copy(w, src)
		if tracked {
			var rm message
			if json.Unmarshal(buf.Bytes(), &rm) == nil && rm.isResponse() {
				go postResult(&h.Cfg, h.Sender, &rm, p)
			}
		}
	}
}

// relaySSE streams events to the client as they arrive and inspects the
// message answering the tracked request.
func (h *HTTP) relaySSE(w http.ResponseWriter, body io.Reader, id json.RawMessage, p pending, tracked bool) {
	fl, _ := w.(http.Flusher)
	r := bufio.NewReaderSize(body, 64<<10)
	var data bytes.Buffer
	for {
		line, err := r.ReadBytes('\n')
		if len(line) > 0 {
			_, _ = w.Write(line)
			t := bytes.TrimRight(line, "\r\n")
			switch {
			case len(t) == 0: // end of one event
				if fl != nil {
					fl.Flush()
				}
				if tracked && data.Len() > 0 {
					var rm message
					if json.Unmarshal(data.Bytes(), &rm) == nil && rm.isResponse() && bytes.Equal(rm.ID, id) {
						go postResult(&h.Cfg, h.Sender, &rm, p)
						tracked = false
					}
				}
				data.Reset()
			case bytes.HasPrefix(t, []byte("data:")):
				if data.Len() < MaxBody {
					data.Write(bytes.TrimPrefix(bytes.TrimPrefix(t, []byte("data:")), []byte(" ")))
					data.WriteByte('\n')
				}
			}
		}
		if err != nil {
			if fl != nil {
				fl.Flush()
			}
			return
		}
	}
}

func loopbackOrigin(o string) bool {
	u, err := url.Parse(o)
	if err != nil {
		return false
	}
	host := u.Hostname()
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

type limitedBuffer struct {
	b   *bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if room := l.max - l.b.Len(); room > 0 {
		if len(p) > room {
			l.b.Write(p[:room])
		} else {
			l.b.Write(p)
		}
	}
	return len(p), nil
}
