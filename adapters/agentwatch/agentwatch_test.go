package agentwatch

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/agentv-dev/agentv-shield/internal/proctree"
)

func TestDetect(t *testing.T) {
	cases := []struct {
		p    proctree.Proc
		want string
	}{
		{proctree.Proc{Name: "claude.exe", Exe: `C:\Users\a\.local\bin\claude.exe`}, "claude-code"},
		{proctree.Proc{Name: "claude.exe", Exe: `C:\Users\a\AppData\Local\AnthropicClaude\app-1.2\claude.exe`}, ""},
		{proctree.Proc{Name: "Claude", Exe: `/Applications/Claude.app/Contents/MacOS/Claude`}, ""},
		{proctree.Proc{Name: "node.exe", Cmdline: `node C:\npm\node_modules\@openai\codex\bin\codex.js`}, "codex-cli"},
		{proctree.Proc{Name: "python.exe", Cmdline: `C:\Python312\python.exe C:\Python312\Scripts\aider --model x`}, "aider"},
		{proctree.Proc{Name: "node", Cmdline: `node /usr/lib/node_modules/@openai/codex/bin/codex.js`}, "codex-cli"},
		{proctree.Proc{Name: "node", Cmdline: `node /x/node_modules/@anthropic-ai/claude-code/cli.js`}, "claude-code"},
		{proctree.Proc{Name: "python3", Cmdline: `python3 -m aider --model x`}, "aider"},
		{proctree.Proc{Name: "python3", Cmdline: `python3 manage.py runserver`}, ""},
		{proctree.Proc{Name: "node", Cmdline: `node server.js`}, ""},
		{proctree.Proc{Name: "Code.exe"}, ""},
		// Claude Code's installer on Linux and macOS: the file is named after the version.
		{proctree.Proc{Name: "2.1.353", Exe: "/home/a/.local/share/claude/versions/2.1.353", Cmdline: "claude"}, "claude-code"},
		{proctree.Proc{Name: "2.1.353", Exe: "/opt/other/2.1.353", Cmdline: "/opt/other/2.1.353"}, ""},
		{proctree.Proc{Name: "claude", Exe: "/Users/a/Library/Application Support/Claude/claude-code/2.1.353/claude.app/Contents/MacOS/claude"}, "claude-code"},
		{proctree.Proc{Name: "codex-aarch64-apple-darwin", Exe: "/opt/codex-aarch64-apple-darwin", Cmdline: "codex --model x"}, "codex-cli"},
		{proctree.Proc{Name: "vim", Exe: "/usr/bin/vim", Cmdline: "vim claude"}, ""},
	}
	for _, c := range cases {
		if got := Detect(c.p); got != c.want {
			t.Errorf("%+v: got %q want %q", c.p, got, c.want)
		}
	}
}

// TestFollowsAnAgentStartedNormally runs a copy of cmd.exe named codex.exe
// that starts children, and checks the watcher reports the agent, its
// commands with the working folder, and its end.
func TestFollowsAnAgentStartedNormally(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("uses cmd.exe")
	}
	dir := t.TempDir()
	fake := filepath.Join(dir, "codex.exe")
	b, err := os.ReadFile(filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe"))
	if err != nil {
		t.Skip(err)
	}
	if err := os.WriteFile(fake, b, 0o755); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var got []Event
	w := &Watcher{Scan: 100 * time.Millisecond, Sample: 20 * time.Millisecond, Emit: func(e Event) {
		mu.Lock()
		got = append(got, e)
		mu.Unlock()
	}, Ignore: func(p proctree.Proc, _ []proctree.Proc) bool { return !strings.EqualFold(p.Exe, fake) }}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go w.Run(ctx)
	time.Sleep(200 * time.Millisecond)
	cmd := exec.Command(fake, "/c", "ping -n 2 127.0.0.1 >nul & whoami >nul & ping -n 2 127.0.0.1 >nul")
	cmd.Dir = dir
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(got)
		ended := n > 0 && got[n-1].Kind == "agent_end"
		mu.Unlock()
		if ended {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	var kinds, names []string
	for _, e := range got {
		kinds = append(kinds, e.Kind)
		names = append(names, strings.ToLower(e.Proc.Name))
		if e.Agent != "codex-cli" || e.Session == "" {
			t.Fatalf("bad event %+v", e)
		}
	}
	if len(got) < 3 || got[0].Kind != "agent_start" || got[len(got)-1].Kind != "agent_end" {
		t.Fatalf("events: %v %v", kinds, names)
	}
	if !strings.EqualFold(filepath.Clean(got[0].CWD), filepath.Clean(dir)) {
		t.Fatalf("cwd %q want %q", got[0].CWD, dir)
	}
	joined := strings.Join(names, " ")
	if !strings.Contains(joined, "ping.exe") {
		t.Fatalf("children not seen: %v", names)
	}
	t.Logf("events: %v %v", kinds, names)
}

func TestArgsOf(t *testing.T) {
	for in, want := range map[string]string{
		`"C:\Program Files\Git\bin\bash.exe" -c "x y"`:            `-c "x y"`,
		`"C:\Program Files\Git\bin\..\usr\bin\bash.exe" -c "x y"`: `-c "x y"`,
		`bash -c ls`: `-c ls`,
		`whoami`:     ``,
	} {
		if got := ArgsOf(in); got != want {
			t.Errorf("%s: %q want %q", in, got, want)
		}
	}
}

func TestAppHelper(t *testing.T) {
	for exe, want := range map[string]bool{
		`C:\Users\a\AppData\Local\AnthropicClaude\app-19.1\claude.exe`: true,
		`/Applications/Claude.app/Contents/MacOS/Claude`:               true,
		`C:\Program Files\Git\usr\bin\wc.exe`:                          false,
		`/usr/bin/git`:                                                 false,
	} {
		if got := appHelper(proctree.Proc{Exe: exe}); got != want {
			t.Errorf("%s: %v, want %v", exe, got, want)
		}
	}
}
