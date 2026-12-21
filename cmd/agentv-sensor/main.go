// agentv-sensor is AgentV Shield's optional privileged sensor. It sees file
// opens of sensitive paths by agent processes (and short-lived processes)
// through the OS's kernel event stream, which the unprivileged agentvd
// cannot. It sends events to the user's agentvd and keeps nothing itself.
//
// Run it from an elevated prompt as the same user that runs agentvd:
//
//	agentv-sensor
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"time"

	"github.com/agentv-dev/agentv-shield/adapters/ingest"
	"github.com/agentv-dev/agentv-shield/daemon"
	"github.com/agentv-dev/agentv-shield/daemon/config"
	"github.com/agentv-dev/agentv-shield/sensor"
)

func main() {
	data := flag.String("data-dir", "", "agentvd's data folder (default: this user's)")
	version := flag.Bool("version", false, "print the version")
	flag.Parse()
	if *version {
		fmt.Println("agentv-sensor", daemon.Version)
		return
	}
	if *data == "" {
		d, err := config.DataDir()
		if err != nil {
			fail(err)
		}
		*data = d
	}
	if !sensor.Elevated() {
		fail(fmt.Errorf("agentv-sensor needs administrator rights: run it from an elevated prompt (it reads the kernel event stream)"))
	}
	out, err := ingest.Open(*data)
	if err != nil {
		fail(fmt.Errorf("%v — is agentvd set up for this user? (data folder %s)", err, *data))
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	var st sensor.Stats
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				slog.Info("sensor", "events", st.Events.Load(), "agent_file_opens", st.FileOpens.Load(), "sent", st.Sent.Load(), "dropped", st.Dropped.Load())
			}
		}
	}()
	fmt.Println("AgentV Shield sensor running (Ctrl+C to stop). Sending to", *data)
	err = sensor.Run(ctx, sensor.Home(), *data, out, &st)
	fmt.Printf("sensor stopped: %d kernel events, %d file opens by agents, %d sent, %d dropped\n", st.Events.Load(), st.FileOpens.Load(), st.Sent.Load(), st.Dropped.Load())
	if err != nil {
		fail(err)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}
