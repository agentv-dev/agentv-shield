package server

import (
	"testing"

	"github.com/agentv-dev/agentv-shield/rules/engine"
)

func TestCanPause(t *testing.T) {
	for _, c := range []struct {
		sev  string
		acts []string
		want bool
	}{
		{"pause", []string{"exec"}, true},
		{"pause", nil, true},
		{"pause", []string{"exec", "net_request"}, true},
		{"pause", []string{"net_request"}, false},
		{"warn", []string{"exec"}, false},
	} {
		if got := canPause(engine.Rule{Severity: c.sev, Actions: c.acts}); got != c.want {
			t.Errorf("%s %v: %v", c.sev, c.acts, got)
		}
	}
}
