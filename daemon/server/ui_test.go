package server

import (
	"bufio"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/agentv-dev/agentv-shield/daemon/broker"
	"github.com/agentv-dev/agentv-shield/event"
)

func TestStreamAndDecideEndpoints(t *testing.T) {
	br := broker.New(5*time.Second, true, nil)
	a := &AdminHandler{Token: "adm", Broker: br}
	srv := httptest.NewServer(a.Routes())
	defer srv.Close()

	// Unauthenticated stream is refused.
	if r, _ := http.Get(srv.URL + "/v1/stream?ui=1"); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no token: %d", r.StatusCode)
	}
	req, _ := http.NewRequest("GET", srv.URL+"/v1/stream?ui=1", nil)
	req.Header.Set("X-AgentVShield-Admin", "adm")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	next := func() broker.Msg {
		t.Helper()
		if !sc.Scan() {
			t.Fatal("stream ended")
		}
		var m broker.Msg
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	if m := next(); m.Type != "hello" {
		t.Fatalf("first message %q", m.Type)
	}
	// The stream client counts as a UI: a hold produces a pending message.
	deadline := time.Now().Add(2 * time.Second)
	for !br.UIConnected() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	res := make(chan event.Decision, 1)
	go func() {
		d, _, _ := br.Hold(&event.Event{ID: "e1", Agent: event.Agent{Name: "x"}, ActionType: event.Exec, Target: "rm -rf /"},
			[]event.RuleHit{{ID: "r", Severity: event.Pause, Mode: "enforce"}})
		res <- d
	}()
	m := next()
	if m.Type != "pending" || m.Pending == nil {
		t.Fatalf("got %q", m.Type)
	}
	post := func(body string) int {
		r, _ := http.NewRequest("POST", srv.URL+"/v1/decide", strings.NewReader(body))
		r.Header.Set("X-AgentVShield-Admin", "adm")
		r.Header.Set("X-AgentVShield-Client", "tray")
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if c := post(`{"id":"nope","choice":"stop"}`); c != 404 {
		t.Fatalf("unknown id: %d", c)
	}
	if c := post(`{"id":"` + m.Pending.ID + `","choice":"maybe"}`); c != 400 {
		t.Fatalf("bad choice: %d", c)
	}
	if c := post(`{"id":"` + m.Pending.ID + `","choice":"stop"}`); c != 200 {
		t.Fatalf("decide: %d", c)
	}
	if d := <-res; d != event.UserStopped {
		t.Fatal(d)
	}
	if m := next(); m.Type != "resolved" || m.Resolved.By != "user via tray" {
		t.Fatalf("resolved: %+v", m.Resolved)
	}
}
