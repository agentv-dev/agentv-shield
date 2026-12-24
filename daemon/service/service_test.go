package service

import (
	"encoding/xml"
	"io"
	"strings"
	"testing"
)

func TestLaunchAgent(t *testing.T) {
	exe := `/Users/a & b/Applications/AgentV Shield.app/Contents/MacOS/agentvd`
	for _, daemon := range []bool{true, false} {
		p := launchAgent(label, exe, daemon)
		d := xml.NewDecoder(strings.NewReader(p))
		var texts []string
		for {
			tok, err := d.Token()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatalf("not XML: %v\n%s", err, p)
			}
			if c, ok := tok.(xml.CharData); ok {
				texts = append(texts, string(c))
			}
		}
		if !strings.Contains(strings.Join(texts, "\n"), exe) {
			t.Errorf("path lost: %q", texts)
		}
		// `agentv stop` must hold: only a crash restarts the daemon.
		if strings.Contains(p, "SuccessfulExit") != daemon || strings.Contains(p, "<key>KeepAlive</key><true/>") {
			t.Errorf("KeepAlive (daemon %v):\n%s", daemon, p)
		}
	}
}

func TestSystemdUnit(t *testing.T) {
	u := systemdUnit(`/home/a b/50%/$x/agentvd`)
	if !strings.Contains(u, `ExecStart="/home/a b/50%%/$$x/agentvd"`) {
		t.Error(u)
	}
}

func TestAppBundle(t *testing.T) {
	if got := AppBundle("/A/AgentV Shield.app/Contents/MacOS/agentv-tray"); !strings.HasSuffix(got, "AgentV Shield.app") {
		t.Errorf("bundle %q", got)
	}
	if got := AppBundle("/home/a/.local/bin/agentv-tray"); got != "" {
		t.Errorf("bundle %q", got)
	}
}
