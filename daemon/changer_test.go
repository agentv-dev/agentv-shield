package daemon

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/agentv-dev/agentv-shield/adapters/agentwatch"
	"github.com/agentv-dev/agentv-shield/daemon/pipeline"
	"github.com/agentv-dev/agentv-shield/daemon/server"
	"github.com/agentv-dev/agentv-shield/event"
)

// TestMain doubles as the client process of TestAgentCannotWeakenRules.
func TestMain(m *testing.M) {
	if ep := os.Getenv("AGENTV_TEST_WEAKEN"); ep != "" {
		tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return server.DialAdmin(ctx, ep) }}
		req, _ := http.NewRequest("PUT", "http://agentvd/v1/rules/rce.download_and_execute/mode", strings.NewReader(`{"mode":"watch"}`))
		req.Header.Set("X-AgentVShield-Admin", "adm")
		resp, err := (&http.Client{Transport: tr, Timeout: 10 * time.Second}).Do(req)
		if err != nil {
			os.Stdout.WriteString("ERR " + err.Error())
			os.Exit(0)
		}
		b, _ := io.ReadAll(resp.Body)
		os.Stdout.WriteString(resp.Status + " " + string(b))
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// A process started by an agent holds the right token and still cannot take
// a rule out of Enforce mode, over the real pipe/socket.
func TestAgentCannotWeakenRules(t *testing.T) {
	if runtime.GOOS != "windows" && runtime.GOOS != "linux" {
		t.Skip("the caller cannot be identified on this system")
	}
	c := newControl(t)
	const rule = "rce.download_and_execute"
	if err := c.SetRuleMode(rule, "enforce"); err != nil {
		t.Fatal(err)
	}
	ep := `\\.\pipe\agentv-test-` + filepath.Base(c.dir) + "-" + time.Now().Format("150405.000000")
	if runtime.GOOS != "windows" {
		ep = filepath.Join(c.dir, "a.sock")
	}
	ln, err := server.ListenAdmin(ep)
	if err != nil {
		t.Fatal(err)
	}
	a := &server.AdminHandler{Token: "adm", Control: c, CheckChanger: noAgentChanger(trayOnlyDecider())}
	srv := &http.Server{Handler: a.Routes(), ConnContext: server.ConnContext}
	go srv.Serve(ln)
	defer srv.Close()

	me, _ := os.Executable()
	run := func(cmd *exec.Cmd) string {
		cmd.Env = append(os.Environ(), "AGENTV_TEST_WEAKEN="+ep)
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Run(); err != nil {
			t.Fatalf("%v: %s", err, out.String())
		}
		return out.String()
	}
	mode := func() string { return c.Settings().RuleModes[rule] }

	// A shell named like an agent starts the client.
	shell, name, args := "/bin/sh", "codex", []string{"-c", `"$0"; true`, me}
	if runtime.GOOS == "windows" {
		shell, name, args = filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe"), "codex.exe", []string{"/c", me}
	}
	b, err := os.ReadFile(shell)
	if err != nil {
		t.Skip(err)
	}
	fake := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(fake, b, 0o755); err != nil {
		t.Fatal(err)
	}
	if out := run(exec.Command(fake, args...)); !strings.HasPrefix(out, "403") {
		t.Errorf("agent's request: %s", out)
	}
	if mode() != "enforce" {
		t.Fatal("an agent took the rule out of Enforce mode")
	}

	// Detached from the agent, the request is still not the user's.
	if setsid, err := exec.LookPath("setsid"); err == nil && runtime.GOOS == "linux" {
		log := filepath.Join(c.dir, "detached.log")
		cmd := exec.Command(shell, "-c", `"$1" -f "$0" > "$2" 2>&1 < /dev/null`, me, setsid, log)
		cmd.Env = append(os.Environ(), "AGENTV_TEST_WEAKEN="+ep)
		if err := cmd.Run(); err != nil {
			t.Fatal(err)
		}
		var out []byte
		for i := 0; i < 100 && len(out) == 0; i++ {
			time.Sleep(50 * time.Millisecond)
			out, _ = os.ReadFile(log)
		}
		if !strings.HasPrefix(string(out), "403") || mode() != "enforce" {
			ps, _ := exec.Command("ps", "-eo", "pid,ppid,tty,comm", "--forest").Output()
			t.Errorf("detached request: %s (mode %s)\n%s", out, mode(), ps)
		}
		t.Logf("detached: %s", out)
	}

	// The same request from the user's own shell works — unless this test
	// itself runs under an agent, where it must be refused too.
	above, err := agentwatch.AgentAbove(uint32(os.Getpid()))
	if errors.Is(err, agentwatch.ErrOrphan) || errors.Is(err, agentwatch.ErrDetached) {
		above = "a program that has exited"
	} else if err != nil {
		t.Fatal(err)
	}
	out := run(exec.Command(me))
	if above == "" && (!strings.HasPrefix(out, "200") || mode() != "watch") {
		t.Errorf("user's request: %s (mode %s)", out, mode())
	}
	if above != "" && !strings.HasPrefix(out, "403") {
		t.Errorf("under %s: %s", above, out)
	}
	t.Logf("test runs under agent %q; direct request: %s", above, out)
}

type notes struct{ evs []*event.Event }

func (n *notes) Notify(e *event.Event) { n.evs = append(n.evs, e) }

// A refused change reaches the user at once, names the agent, and never
// reads as something that ran, whatever the tamper rule's mode. An accepted
// change stays quiet.
func TestRefusedChangeIsLoud(t *testing.T) {
	c := newControl(t)
	for _, mode := range []string{"watch", "enforce"} {
		eng, err := LoadEngine(c.dir, map[string]string{"self.tamper": mode})
		if err != nil {
			t.Fatal(err)
		}
		s, n := &sink{}, &notes{}
		pl := pipeline.New(eng, EngineEnv(c.dir), s, n, "dev", "u")
		recordChange(pl, server.Change{What: "pause timeout", By: "user via command line"})
		if len(n.evs) != 0 || s.evs[0].Severity != event.Log || s.evs[0].Agent.Name != "agentv" {
			t.Fatalf("%s: accepted change: %+v", mode, s.evs[0])
		}
		recordChange(pl, server.Change{What: "rule x: mode watch", Refused: "no", Agent: "claude-code"})
		if len(n.evs) != 1 {
			t.Fatalf("%s: %d notifications, want 1", mode, len(n.evs))
		}
		e := n.evs[0]
		if e.Severity != event.Warn || e.Decision != event.AutoStopped || e.Agent.Name != "claude-code" || e.Details["would_pause"] != nil {
			t.Errorf("%s: %s %s by %s %v", mode, e.Severity, e.Decision, e.Agent.Name, e.Details)
		}
	}
}
