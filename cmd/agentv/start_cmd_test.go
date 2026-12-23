package main

import "testing"

func TestClosest(t *testing.T) {
	for in, want := range map[string]string{
		"evnts": "events", "staus": "status", "docter": "doctor", "Rules": "rules", "opne": "open", "xyzzy": "", "x": "",
	} {
		if got := closest(in); got != want {
			t.Errorf("closest(%q) = %q, want %q", in, got, want)
		}
	}
}
