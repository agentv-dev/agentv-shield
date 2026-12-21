package main

import "testing"

func TestBridgeAllowed(t *testing.T) {
	for _, p := range []string{"/v1/status", "/v1/events?workspace=C%3A%5Crepo&limit=50", "/v1/sessions?since=168h", "/v1/pending", "/v1/rules"} {
		if !bridgeAllowed(p) {
			t.Errorf("%s refused", p)
		}
	}
	for _, p := range []string{"/v1/decide", "/v1/settings", "/v1/allowlist", "/v1/rules/x/mode", "/v1/stream", "/v1/status/../decide", "/v1/%73tatus", "v1/status", "", "/v1/events/"} {
		if bridgeAllowed(p) {
			t.Errorf("%s allowed", p)
		}
	}
}
