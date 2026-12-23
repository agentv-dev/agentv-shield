package gateway

import (
	"bytes"
	"io"
	"net/http"
	"testing"
	"time"
)

// A provider may start answering while a long prompt is still uploading. The
// prompt must reach it whole and the client must get the whole answer.
func TestResponseBeforeUploadFinishes(t *testing.T) {
	const size = 120 << 10 // under 256 KB: what an HTTP/1 server swallows itself
	got := make(chan int64, 1)
	h := newHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = http.NewResponseController(w).EnableFullDuplex()
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "event: ping\ndata: {}\n\n")
		w.(http.Flusher).Flush()
		time.Sleep(20 * time.Millisecond)
		n, _ := io.Copy(io.Discard, r.Body)
		got <- n
		_, _ = io.WriteString(w, "event: done\ndata: {}\n\n")
	}))
	c := h.client(true)
	for i := 0; i < 5; i++ {
		req, _ := http.NewRequest("POST", "https://api.anthropic.com/v1/messages", io.NopCloser(&slowReader{r: bytes.NewReader(make([]byte, size))}))
		req.ContentLength = size
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("round %d: %v", i, err)
		}
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if n := <-got; n != size {
			t.Fatalf("round %d: the provider got %d of %d bytes", i, n, size)
		}
		if err != nil || !bytes.Contains(b, []byte("event: done")) {
			t.Fatalf("round %d: answer cut off: %q %v (gateway: %q)", i, b, err, h.next(t).Err)
		}
		h.next(t)
	}
}

// slowReader is an upload that arrives in pieces.
type slowReader struct{ r io.Reader }

func (s *slowReader) Read(p []byte) (int, error) {
	time.Sleep(2 * time.Millisecond)
	if len(p) > 8<<10 {
		p = p[:8<<10]
	}
	return s.r.Read(p)
}
