package sensor

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"

	"github.com/agentv-dev/agentv-shield/adapters/ingest"
	"github.com/agentv-dev/agentv-shield/daemon/server"
	"github.com/agentv-dev/agentv-shield/event"
	"github.com/agentv-dev/agentv-shield/internal/proctree"
	"github.com/agentv-dev/agentv-shield/sensor/etw"
)

// SessionName is the ETW session the sensor owns.
const SessionName = "AgentVShieldSensor"

// Stats are reported on exit and every minute.
type Stats struct {
	Events, FileOpens, Sent, Dropped atomic.Int64
}

// Run consumes kernel events until ctx ends.
func Run(ctx context.Context, home, dataDir string, out *ingest.Client, st *Stats) error {
	list, err := proctree.List()
	if err != nil {
		return err
	}
	self := func(image string) bool {
		l := strings.ToLower(image)
		return strings.Contains(l, "agentv") || strings.Contains(l, "agentvd") || strings.Contains(l, "agentv-sensor")
	}
	described := make([]proctree.Proc, 0, len(list))
	for _, p := range list {
		described = append(described, proctree.Describe(p))
	}
	tr := NewTracker(described, self)
	devs := devicePaths()
	dd := NewDedupe(5 * time.Second)
	slog.Info("sensor: tracking agent processes", "count", tr.Len(), "drives", len(devs))

	s, err := etw.Start(SessionName, []etw.Provider{
		{GUID: etw.KernelProcess, Keywords: etw.KeywordProcess},
		{GUID: etw.KernelFile, Keywords: etw.KeywordFileName | etw.KeywordCreate},
	})
	if err != nil {
		return err
	}
	go func() { <-ctx.Done(); s.Stop() }()

	queue := make(chan server.IngestRequest, 256)
	go func() {
		for r := range queue {
			out.Send(r, 2*time.Second)
		}
	}()
	defer close(queue)

	return s.Consume(func(rec *etw.EventRecord) {
		st.Events.Add(1)
		switch rec.Header.ProviderID {
		case etw.KernelProcess:
			switch rec.Header.ID {
			case etw.EventProcStart:
				pid, ok1 := etw.Uint32(rec, "ProcessID")
				ppid, ok2 := etw.Uint32(rec, "ParentProcessID")
				if !ok1 || !ok2 {
					return
				}
				img := devs.ToDOS(etw.String(rec, "ImageName"))
				tr.Started(pid, ppid, img, proctree.Describe)
			case etw.EventProcStop:
				if pid, ok := etw.Uint32(rec, "ProcessID"); ok {
					tr.Stopped(pid)
				}
			}
		case etw.KernelFile:
			if rec.Header.ID != etw.EventFileCreate {
				return
			}
			pr, ok := tr.Lookup(rec.Header.ProcessID)
			if !ok {
				return
			}
			st.FileOpens.Add(1)
			opts, _ := etw.Uint32(rec, "CreateOptions")
			write, dir := Disposition(opts)
			if dir {
				return
			}
			path := devs.ToDOS(etw.String(rec, "FileName"))
			if path == "" || !Interesting(path, home, dataDir) || !dd.First(fmt.Sprint(rec.Header.ProcessID, path)) {
				return
			}
			action, op := event.FileRead, "open"
			if write {
				action, op = event.FileWrite, "create"
			}
			r := server.IngestRequest{
				Layer: event.LayerFS, Agent: event.Agent{Name: pr.Agent, DetectedBy: "etw-sensor"},
				SessionID: fmt.Sprintf("etw-%s-%d", pr.Agent, pr.RootPID), Action: action, Tool: op,
				Target: path, Path: path, Phase: "pre",
				Details: map[string]any{"pid": rec.Header.ProcessID, "image": pr.Image, "agent_pid": pr.RootPID,
					"attribution": "kernel file event from a process of this agent"},
			}
			select {
			case queue <- r:
				st.Sent.Add(1)
			default:
				st.Dropped.Add(1)
			}
		}
	})
}

// devicePaths maps \Device\HarddiskVolumeN to drive letters.
func devicePaths() DevicePaths {
	m := DevicePaths{}
	buf := make([]uint16, 1024)
	for c := 'A'; c <= 'Z'; c++ {
		drive := string(c) + ":"
		d, _ := windows.UTF16PtrFromString(drive)
		n, err := windows.QueryDosDevice(d, &buf[0], uint32(len(buf)))
		if err != nil || n == 0 {
			continue
		}
		m[strings.ToLower(windows.UTF16ToString(buf))] = drive
	}
	return m
}

// Elevated reports whether this process runs with administrator rights.
func Elevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

// Home is the user's profile folder.
func Home() string { h, _ := os.UserHomeDir(); return h }
