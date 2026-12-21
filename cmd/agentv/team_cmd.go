package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/user"
	"runtime"
	"strings"
	"time"

	"github.com/agentv-dev/agentv-shield/daemon"
	"github.com/agentv-dev/agentv-shield/daemon/client"
	"github.com/agentv-dev/agentv-shield/team"
)

func cmdTeam(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: agentv team join URL --token TOKEN | status | leave")
	}
	dir := dataDir()
	switch args[0] {
	case "join":
		fs := flag.NewFlagSet("team join", flag.ExitOnError)
		token := fs.String("token", "", "enrolment token from the dashboard's Devices page")
		rest := args[1:]
		var urlArg string
		if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") { // URL first
			urlArg, rest = rest[0], rest[1:]
		}
		_ = fs.Parse(rest)
		if urlArg == "" && fs.NArg() == 1 {
			urlArg = fs.Arg(0)
		}
		if urlArg == "" || *token == "" {
			return errors.New("usage: agentv team join URL --token TOKEN")
		}
		base, err := team.CheckURL(urlArg)
		if err != nil {
			return err
		}
		if st, _ := team.Load(dir); st != nil && !st.Revoked {
			return fmt.Errorf("already connected to %s (%s); run `agentv team leave` first", st.OrgName, st.URL)
		}
		_ = team.Remove(dir) // a fresh device secret for every enrolment
		tok, err := team.DeviceToken(dir)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		r, err := (&team.Client{Base: base, Token: tok}).Enroll(ctx, *token, deviceInfo())
		if err != nil {
			_ = team.Remove(dir)
			return err
		}
		st := &team.State{URL: base, OrgID: r.OrgID, OrgName: r.OrgName, DeviceID: r.DeviceID, PolicyKey: r.PolicyKey, EnrolledAt: time.Now().UTC()}
		if err := team.Save(dir, st); err != nil {
			return err
		}
		fmt.Printf("Connected this device to %s (%s).\n", r.OrgName, base)
		fmt.Println("Sent from now on: metadata of agent activity (agent, action, target with secrets removed, rule, tokens, cost).")
		fmt.Println("Not sent: prompt text, file contents, request bodies — unless your organisation's signed policy turns on redacted details.")
		fmt.Printf("Organisation policy key (pinned): %s\n", fingerprint(r.PolicyKey))
		if kickDaemon(dir) {
			fmt.Println("The daemon is uploading now.")
		} else {
			fmt.Println("The daemon will start uploading when it next runs.")
		}
		return nil
	case "status":
		st, err := team.Load(dir)
		if err != nil {
			return err
		}
		if st == nil {
			fmt.Println("Not connected to a team dashboard.")
			return nil
		}
		fmt.Printf("Organisation:  %s\nDashboard:     %s\nDevice:        %s\n", st.OrgName, st.URL, st.DeviceID)
		fmt.Printf("Policy:        version %d (key %s)\n", st.PolicyVersion, fingerprint(st.PolicyKey))
		fmt.Printf("Uploaded:      %d events\n", st.Uploaded)
		if !st.LastSync.IsZero() {
			fmt.Printf("Last sync:     %s ago\n", time.Since(st.LastSync).Round(time.Second))
		}
		if st.Revoked {
			fmt.Println("State:         removed by the organisation; nothing is uploaded (run `agentv team leave`)")
		} else if st.LastError != "" {
			fmt.Println("Last error:   ", st.LastError)
		}
		return nil
	case "leave":
		st, err := team.Load(dir)
		if err != nil {
			return err
		}
		if st == nil {
			fmt.Println("Not connected to a team dashboard.")
			return nil
		}
		if tok, err := team.DeviceToken(dir); err == nil && !st.Revoked {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			if err := (&team.Client{Base: st.URL, Token: tok}).Leave(ctx); err != nil {
				fmt.Fprintln(os.Stderr, "note: could not tell the dashboard:", err)
			}
			cancel()
		}
		if err := team.Remove(dir); err != nil {
			return err
		}
		fmt.Printf("Disconnected from %s.\n", st.OrgName)
		if kickDaemon(dir) {
			fmt.Println("Organisation rule settings no longer apply.")
		} else {
			fmt.Println("Organisation rule settings stop applying when the daemon next starts.")
		}
		return nil
	}
	return fmt.Errorf("unknown team command %q", args[0])
}

func deviceInfo() team.DeviceInfo {
	h, _ := os.Hostname()
	u := ""
	if cu, err := user.Current(); err == nil {
		u = cu.Username
	}
	return team.DeviceInfo{Hostname: h, OS: runtime.GOOS, Arch: runtime.GOARCH, User: u, Version: daemon.Version}
}

func fingerprint(keyB64 string) string {
	if len(keyB64) > 16 {
		return keyB64[:16] + "…"
	}
	return keyB64
}

// kickDaemon asks a running agentvd to sync now; it syncs on its own
// within 30 seconds otherwise.
// It reports whether the daemon was reached.
func kickDaemon(dir string) bool {
	c, err := client.New(dir)
	if err == nil {
		err = c.Send("POST", "/v1/team/sync", nil, nil)
	}
	return err == nil
}
