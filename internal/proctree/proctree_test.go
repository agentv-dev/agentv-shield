package proctree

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
)

// TestTracksGrandchildren launches a shell that launches a child which
// sleeps briefly, and checks both are reported with command lines.
func TestTracksGrandchildren(t *testing.T) {
	if runtime.GOOS != "windows" && runtime.GOOS != "linux" {
		t.Skip("descendant sampling not implemented on " + runtime.GOOS)
	}
	var cmd *exec.Cmd
	marker := "agentv-proctree-marker"
	if runtime.GOOS == "windows" {
		// cmd -> powershell (sleeps 600 ms)
		cmd = exec.Command("cmd", "/c", "powershell -NoProfile -Command \"Start-Sleep -Milliseconds 600; '"+marker+"'\"")
	} else {
		cmd = exec.Command("sh", "-c", "sh -c 'sleep 0.6; echo "+marker+"'")
	}
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var started []Proc
	var exits []Exit
	tr := &Tracker{Root: uint32(cmd.Process.Pid), Interval: 20 * time.Millisecond,
		OnStart: func(p Proc) { mu.Lock(); started = append(started, p); mu.Unlock() },
		OnExit:  func(e Exit) { mu.Lock(); exits = append(exits, e); mu.Unlock() }}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { tr.Run(ctx); close(done) }()
	_ = cmd.Wait()
	time.Sleep(100 * time.Millisecond)
	cancel()
	<-done
	mu.Lock()
	defer mu.Unlock()
	found := false
	for _, p := range started {
		t.Logf("start pid=%d ppid=%d name=%s cmd=%q", p.PID, p.PPID, p.Name, p.Cmdline)
		if strings.Contains(p.Cmdline, marker) {
			found = true
		}
	}
	if !found {
		t.Fatalf("descendant with marker not seen among %d processes", len(started))
	}
	if runtime.GOOS == "windows" {
		ok := false
		for _, e := range exits {
			if strings.Contains(e.Cmdline, marker) && e.CodeKnow && e.Code == 0 {
				ok = true
			}
		}
		if !ok {
			t.Fatalf("exit code of descendant not reported: %+v", exits)
		}
	}
}

func TestListDescribeCwd(t *testing.T) {
	ps, err := List()
	if err != nil {
		t.Skip("process list not supported:", err)
	}
	self := uint32(os.Getpid())
	var me *Proc
	for i := range ps {
		if ps[i].PID == self {
			me = &ps[i]
		}
	}
	if me == nil {
		t.Fatal("own process not listed")
	}
	d := Describe(*me)
	if d.Cmdline == "" || d.Exe == "" {
		t.Fatalf("describe: %+v", d)
	}
	if runtime.GOOS == "windows" || runtime.GOOS == "linux" {
		wd, _ := os.Getwd()
		if got := Cwd(self); !strings.EqualFold(filepath.Clean(got), filepath.Clean(wd)) {
			t.Fatalf("cwd %q, want %q", got, wd)
		}
	}
}
