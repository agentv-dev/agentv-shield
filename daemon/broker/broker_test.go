package broker

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/agentv-dev/agentv-shield/event"
)

var key = []byte("0123456789abcdef0123456789abcdef")

func pauseHit() []event.RuleHit {
	return []event.RuleHit{{ID: "destructive.rm_outside_workspace", Severity: event.Pause, Mode: "enforce", Explain: "rm -rf outside the workspace"}}
}

func newEv() *event.Event {
	return &event.Event{ID: event.NewID(), Agent: event.Agent{Name: "claude-code"}, ActionType: event.Exec, Target: "rm -rf /home/dev/other", Workspace: "/home/dev/proj"}
}

// waitPending returns the next pending prompt from the stream.
func waitPending(t *testing.T, ch <-chan Msg) *Pending {
	t.Helper()
	for {
		select {
		case m := <-ch:
			if m.Type == "pending" {
				return m.Pending
			}
		case <-time.After(2 * time.Second):
			t.Fatal("no pending prompt published")
		}
	}
}

func TestNoUIDefersToAgent(t *testing.T) {
	b := New(time.Second, true, nil)
	// A non-UI subscriber (e.g. a log viewer) cannot answer prompts.
	_, _, cancel := b.Subscribe(false)
	defer cancel()
	d, _, by := b.Hold(newEv(), pauseHit())
	if d != event.DeferredToAgent || by != "no_ui" {
		t.Fatalf("%s %s", d, by)
	}
}

func TestAllowOnceAndStop(t *testing.T) {
	b := New(5*time.Second, true, nil)
	ch, _, cancel := b.Subscribe(true)
	defer cancel()
	for _, tc := range []struct {
		c    Choice
		want event.Decision
	}{{AllowOnce, event.UserAllowed}, {Stop, event.UserStopped}} {
		res := make(chan event.Decision, 1)
		go func() { d, _, _ := b.Hold(newEv(), pauseHit()); res <- d }()
		p := waitPending(t, ch)
		if len(p.Rules) != 1 || p.Target == "" || p.TimeoutAction != "stop" {
			t.Fatalf("pending view: %+v", p)
		}
		if err := b.Resolve(p.ID, tc.c, "", "user"); err != nil {
			t.Fatal(err)
		}
		if d := <-res; d != tc.want {
			t.Fatalf("%s -> %s, want %s", tc.c, d, tc.want)
		}
		if err := b.Resolve(p.ID, tc.c, "", "user"); err != ErrUnknown {
			t.Fatal("second answer accepted")
		}
	}
}

func TestTimeoutStopsAndAllows(t *testing.T) {
	for _, stop := range []bool{true, false} {
		b := New(50*time.Millisecond, stop, nil)
		_, _, cancel := b.Subscribe(true)
		d, wait, by := b.Hold(newEv(), pauseHit())
		cancel()
		want := event.AutoStopped
		if !stop {
			want = event.AutoAllowed
		}
		if d != want || by != "timeout" || wait < 40 {
			t.Fatalf("stop=%v: %s by %s after %.0f ms", stop, d, by, wait)
		}
		if len(b.PendingList()) != 0 {
			t.Fatal("timed-out prompt left pending")
		}
	}
}

func TestAlwaysAllowScopesAndSignature(t *testing.T) {
	path := filepath.Join(t.TempDir(), "allowlist.json")
	al, err := LoadAllowList(path, key)
	if err != nil {
		t.Fatal(err)
	}
	b := New(5*time.Second, true, al)
	ch, _, cancel := b.Subscribe(true)
	defer cancel()

	ev := newEv()
	go b.Hold(ev, pauseHit())
	p := waitPending(t, ch)
	if err := b.Resolve(p.ID, AlwaysAllow, "target", "user"); err != nil {
		t.Fatal(err)
	}
	if _, ok := al.Allowed("destructive.rm_outside_workspace", ev.Target, ev.Workspace); !ok {
		t.Fatal("exact target not allowed")
	}
	if _, ok := al.Allowed("destructive.rm_outside_workspace", "rm -rf /", ev.Workspace); ok {
		t.Fatal("target scope leaked to another command")
	}
	if _, ok := al.Allowed("destructive.rm_outside_workspace", ev.Target, "/home/dev/elsewhere"); ok {
		t.Fatal("entry leaked to another workspace")
	}

	// Reload: the signed entry survives.
	al2, _ := LoadAllowList(path, key)
	if len(al2.List()) != 1 || al2.Rejected != 0 {
		t.Fatalf("reload: %d entries, %d rejected", len(al2.List()), al2.Rejected)
	}

	// An entry added by editing the file (e.g. by an agent) is ignored.
	var entries []Entry
	b2, _ := os.ReadFile(path)
	_ = json.Unmarshal(b2, &entries)
	entries = append(entries, Entry{ID: "forged", RuleID: "self.tamper", Created: time.Now(), MAC: "00"})
	entries[0].Target = "rm -rf /" // widen the real entry
	b3, _ := json.Marshal(entries)
	_ = os.WriteFile(path, b3, 0o600)
	al3, _ := LoadAllowList(path, key)
	if len(al3.List()) != 0 || al3.Rejected != 2 {
		t.Fatalf("tampered file: %d accepted, %d rejected", len(al3.List()), al3.Rejected)
	}
	// Wrong key (another machine / reset keystore) rejects everything.
	al4, _ := LoadAllowList(path, []byte("ffffffffffffffffffffffffffffffff"))
	if len(al4.List()) != 0 {
		t.Fatal("entries accepted under a different key")
	}
}

func TestWorkspaceScope(t *testing.T) {
	al, _ := LoadAllowList(filepath.Join(t.TempDir(), "a.json"), key)
	b := New(5*time.Second, true, al)
	ch, _, cancel := b.Subscribe(true)
	defer cancel()
	ev := newEv()
	go b.Hold(ev, pauseHit())
	p := waitPending(t, ch)
	if err := b.Resolve(p.ID, AlwaysAllow, "workspace", "user"); err != nil {
		t.Fatal(err)
	}
	if _, ok := al.Allowed("destructive.rm_outside_workspace", "rm -rf /tmp/anything", ev.Workspace); !ok {
		t.Fatal("workspace scope did not cover another target in the workspace")
	}
	if _, ok := al.Allowed("rce.download_and_execute", ev.Target, ev.Workspace); ok {
		t.Fatal("entry covered a different rule")
	}
}

func TestSlowSubscriberDoesNotBlock(t *testing.T) {
	b := New(time.Second, true, nil)
	_, _, cancel := b.Subscribe(false) // never read
	defer cancel()
	done := make(chan struct{})
	go func() {
		for i := 0; i < 2000; i++ {
			b.Enqueue(newEv())
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("publishing blocked on a slow subscriber")
	}
}

func holdAsync(b *Broker, ev *event.Event) chan [2]string {
	res := make(chan [2]string, 1)
	go func() { d, _, by := b.Hold(ev, pauseHit()); res <- [2]string{string(d), by} }()
	return res
}

func TestLastUIDisconnectReleasesToAgent(t *testing.T) {
	b := New(time.Minute, true, nil)
	ch, _, cancel := b.Subscribe(true)
	res := holdAsync(b, newEv())
	waitPending(t, ch)
	cancel() // tray crashed or quit
	select {
	case r := <-res:
		if r[0] != string(event.DeferredToAgent) || r[1] != "ui_disconnected" {
			t.Fatalf("got %v", r)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("hold not released when the last UI left")
	}
}

func TestCloseReleasesAndRefuses(t *testing.T) {
	b := New(time.Minute, true, nil)
	ch, _, cancel := b.Subscribe(true)
	defer cancel()
	res := holdAsync(b, newEv())
	waitPending(t, ch)
	b.Close()
	if r := <-res; r[0] != string(event.DeferredToAgent) || r[1] != "daemon_stopping" {
		t.Fatalf("got %v", r)
	}
	if d, _, by := b.Hold(newEv(), pauseHit()); d != event.DeferredToAgent || by != "daemon_stopping" {
		t.Fatalf("hold after close: %s %s", d, by)
	}
}

func TestMaxPendingDefers(t *testing.T) {
	b := New(time.Minute, true, nil)
	b.MaxPending = 1
	ch, _, cancel := b.Subscribe(true)
	defer cancel()
	first := holdAsync(b, newEv())
	p := waitPending(t, ch)
	if d, _, by := b.Hold(newEv(), pauseHit()); d != event.DeferredToAgent || by != "too_many_pending" {
		t.Fatalf("second hold: %s %s", d, by)
	}
	_ = b.Resolve(p.ID, Stop, "", "user")
	<-first
}

func TestWorkspaceScopeWithoutWorkspaceNarrowsToTarget(t *testing.T) {
	dir := t.TempDir()
	al, _ := LoadAllowList(filepath.Join(dir, "allow.json"), key)
	b := New(time.Minute, true, al)
	ch, _, cancel := b.Subscribe(true)
	defer cancel()
	ev := newEv()
	ev.Workspace = "" // not inside a repository
	res := holdAsync(b, ev)
	p := waitPending(t, ch)
	if err := b.Resolve(p.ID, AlwaysAllow, "workspace", "user"); err != nil {
		t.Fatal(err)
	}
	<-res
	list := al.List()
	if len(list) != 1 || list[0].Target != ev.Target {
		t.Fatalf("entry not narrowed to the target: %+v", list)
	}
	if _, ok := al.Allowed(p.Rules[0].ID, "some other command", ""); ok {
		t.Fatal("entry matches other targets")
	}
	if err := al.Add(Entry{RuleID: "x"}); err != ErrTooBroad {
		t.Fatalf("empty entry accepted: %v", err)
	}
}

func TestLateAnswerAtTimeoutIsConsistent(t *testing.T) {
	// Answer right at the deadline many times: the returned decision must
	// always match what was published as resolved.
	for i := 0; i < 50; i++ {
		b := New(20*time.Millisecond, true, nil)
		ch, _, cancel := b.Subscribe(true)
		res := holdAsync(b, newEv())
		p := waitPending(t, ch)
		time.Sleep(19 * time.Millisecond)
		err := b.Resolve(p.ID, AllowOnce, "", "user")
		r := <-res
		if err == nil && r[0] != string(event.UserAllowed) {
			t.Fatalf("answer accepted but decision was %v", r)
		}
		if err != nil && r[0] != string(event.AutoStopped) {
			t.Fatalf("answer refused but decision was %v", r)
		}
		cancel()
	}
}
