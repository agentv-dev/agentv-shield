package mcp

import (
	"bufio"
	"encoding/json"
	"io"
	"log/slog"
	"sync"
	"time"
)

// Stdio relays between a client (in/out) and a server (srvIn/srvOut).
// Messages are forwarded as soon as they are read; only tools/call
// requests wait for AgentV Shield's decision, each in its own goroutine so
// other traffic keeps flowing while a call is held for the user.
type Stdio struct {
	Cfg    Config
	Sender Sender

	mu      sync.Mutex
	pending map[string]pending
	outMu   sync.Mutex     // serialises writes to the client
	srvMu   sync.Mutex     // serialises writes to the server
	held    sync.WaitGroup // tool calls being checked (client side)
	post    sync.WaitGroup // results being scanned (server side)
}

// Run relays until the client closes its input (then the server's input is
// closed) and the server closes its output.
func (s *Stdio) Run(in io.Reader, out io.Writer, srvIn io.WriteCloser, srvOut io.Reader) error {
	s.pending = map[string]pending{}
	errc := make(chan error, 2)
	go func() { errc <- s.clientToServer(in, out, srvIn) }()
	go func() { errc <- s.serverToClient(srvOut, out) }()
	err := <-errc
	err2 := <-errc
	s.post.Wait()
	if err == nil {
		err = err2
	}
	return err
}

func (s *Stdio) clientToServer(in io.Reader, out io.Writer, srvIn io.WriteCloser) error {
	defer srvIn.Close()
	r := bufio.NewReaderSize(in, 64<<10)
	for {
		line, err := readLine(r)
		if len(line) > 0 {
			s.fromClient(line, out, srvIn)
		}
		if err != nil {
			if err == io.EOF {
				s.held.Wait() // let held calls finish before closing the server's input
				return nil
			}
			return err
		}
	}
}

func (s *Stdio) fromClient(line []byte, out io.Writer, srvIn io.Writer) {
	var m message
	if json.Unmarshal(line, &m) != nil || !m.isRequest() {
		s.toServer(srvIn, line)
		return
	}
	switch m.Method {
	case "tools/call":
		var p callParams
		_ = json.Unmarshal(m.Params, &p)
		s.remember(m.ID, pending{method: m.Method, tool: p.Name, start: time.Now()})
		s.held.Add(1)
		go func() {
			defer s.held.Done()
			if reply := preCall(&s.Cfg, s.Sender, &m); reply != nil {
				s.forget(m.ID)
				s.toClient(out, reply)
				return
			}
			s.toServer(srvIn, line)
		}()
	case "tools/list":
		s.remember(m.ID, pending{method: m.Method, start: time.Now()})
		s.toServer(srvIn, line)
	default:
		s.toServer(srvIn, line)
	}
}

func (s *Stdio) serverToClient(srvOut io.Reader, out io.Writer) error {
	r := bufio.NewReaderSize(srvOut, 64<<10)
	for {
		line, err := readLine(r)
		if len(line) > 0 {
			s.toClient(out, line) // pass on first, inspect after
			var m message
			if json.Unmarshal(line, &m) == nil && m.isResponse() {
				if p, ok := s.take(m.ID); ok {
					s.post.Add(1)
					go func() { defer s.post.Done(); postResult(&s.Cfg, s.Sender, &m, p) }()
				}
			}
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}

func (s *Stdio) toClient(out io.Writer, b []byte) {
	s.outMu.Lock()
	defer s.outMu.Unlock()
	if _, err := out.Write(append(b, '\n')); err != nil {
		slog.Debug("mcp: write to client failed", "err", err)
	}
}

func (s *Stdio) toServer(w io.Writer, b []byte) {
	s.srvMu.Lock()
	defer s.srvMu.Unlock()
	_, _ = w.Write(append(b, '\n'))
}

func (s *Stdio) remember(id json.RawMessage, p pending) {
	s.mu.Lock()
	if len(s.pending) < 10000 {
		s.pending[string(id)] = p
	}
	s.mu.Unlock()
}

func (s *Stdio) forget(id json.RawMessage) { s.mu.Lock(); delete(s.pending, string(id)); s.mu.Unlock() }

func (s *Stdio) take(id json.RawMessage) (pending, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.pending[string(id)]
	delete(s.pending, string(id))
	return p, ok
}

// readLine returns one whole line without its terminator (\n or \r\n).
// A message is never split: splitting would corrupt the stream.
func readLine(r *bufio.Reader) ([]byte, error) {
	var buf []byte
	for {
		chunk, err := r.ReadSlice('\n')
		buf = append(buf, chunk...)
		if err == bufio.ErrBufferFull {
			continue
		}
		n := len(buf)
		if n > 0 && buf[n-1] == '\n' {
			buf = buf[:n-1]
			if n > 1 && buf[n-2] == '\r' {
				buf = buf[:n-2]
			}
		}
		return buf, err
	}
}
