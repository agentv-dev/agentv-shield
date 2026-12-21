package gateway

import (
	"encoding/base64"
	"net/http"
	"testing"
)

func TestIdentFrom(t *testing.T) {
	h := func(userpass string) http.Header {
		return http.Header{"Proxy-Authorization": {"Basic " + base64.StdEncoding.EncodeToString([]byte(userpass))}}
	}
	sess := "run-0123456789abcdef0123456789abcdef"
	for in, want := range map[string]ident{
		"Claude-Code:x":        {"claude-code", ""},
		"aider:" + sess:        {"aider", sess},
		"bad name!:" + sess:    {"", sess},
		"codex:run-NOTHEX":     {"codex", ""},
		"codex:" + sess + "ff": {"codex", ""},
	} {
		if got := identFrom(h(in)); got != want {
			t.Errorf("%q -> %+v, want %+v", in, got, want)
		}
	}
	if got := identFrom(http.Header{}); got != (ident{}) {
		t.Errorf("no header -> %+v", got)
	}
}
