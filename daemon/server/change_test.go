package server

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/agentv-dev/agentv-shield/rules/engine"
)

type fakeControl struct{ calls int }

func (f *fakeControl) Settings() Settings                  { return Settings{} }
func (f *fakeControl) SetSettings(Settings) error          { f.calls++; return nil }
func (f *fakeControl) SetRuleMode(string, string) error    { f.calls++; return nil }
func (f *fakeControl) SetRuleModes([]string, string) error { f.calls++; return nil }

// Every route that changes protection asks who is calling, and a refusal
// changes nothing and is recorded.
func TestProtectionChangesAreVetted(t *testing.T) {
	ctl := &fakeControl{}
	stops := make(chan string, 1)
	var seen []Change
	var refuse error
	a := &AdminHandler{Token: "adm", Control: ctl, Rules: func() []engine.Rule { return nil }, Shutdown: func(r string) { stops <- r },
		CheckChanger: func(net.Conn) (string, error) { return "user via test", refuse },
		OnChange:     func(c Change) { seen = append(seen, c) }}
	do := func(method, path, body string) int {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("X-AgentVShield-Admin", "adm")
		w := httptest.NewRecorder()
		a.Routes().ServeHTTP(w, r)
		return w.Code
	}
	reqs := [][3]string{
		{"PUT", "/v1/rules/rce.download_and_execute/mode", `{"mode":"watch"}`},
		{"PUT", "/v1/settings", `{"pause_timeout_sec":5,"pause_timeout_action":"allow"}`},
		{"PUT", "/v1/pausing", `{"mode":"watch"}`},
		{"POST", "/v1/shutdown", `{"reason":"x"}`},
	}

	refuse = errors.New("an AI agent may not")
	for _, q := range reqs {
		if c := do(q[0], q[1], q[2]); c != http.StatusForbidden {
			t.Errorf("%s %s: %d, want 403", q[0], q[1], c)
		}
	}
	if c := do("DELETE", "/v1/events", ""); c != http.StatusForbidden {
		t.Errorf("deleting the history: %d, want 403", c)
	}
	if ctl.calls != 0 || len(stops) != 0 {
		t.Fatal("a refused change was applied")
	}
	if len(seen) != len(reqs)+1 || seen[0].Refused == "" || !strings.Contains(seen[0].What, "mode watch") {
		t.Fatalf("refusals not recorded: %+v", seen)
	}
	if c := do("GET", "/v1/settings", ""); c != 200 {
		t.Errorf("reading settings: %d", c)
	}

	refuse, seen = nil, nil
	for _, q := range reqs {
		if c := do(q[0], q[1], q[2]); c/100 != 2 {
			t.Errorf("%s %s: %d", q[0], q[1], c)
		}
	}
	<-stops
	if ctl.calls != 3 || len(seen) != 3 || seen[0].By != "user via test" {
		t.Fatalf("accepted changes: %d applied, recorded %+v", ctl.calls, seen)
	}
}
