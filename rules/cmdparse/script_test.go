package cmdparse

import (
	"reflect"
	"testing"
)

func TestScripts(t *testing.T) {
	for _, c := range []struct {
		line, shell string
		want        []Script
	}{
		{"bash -e -o pipefail setup.sh --fast", "bash", []Script{{"setup.sh", "bash", ""}}},
		{"cd tools && ./run.sh", "bash", []Script{{"./run.sh", "bash", "tools"}}},
		{"sudo ./configure", "bash", []Script{{"./configure", "", ""}}},
		{"source env.sh; . lib/x", "bash", []Script{{"env.sh", "bash", ""}, {"lib/x", "bash", ""}}},
		{"bash < job.sh", "bash", []Script{{"job.sh", "bash", ""}}},
		{`powershell -NoProfile -ExecutionPolicy Bypass -File C:\w\a.ps1 -X 1`, "powershell", []Script{{`C:\w\a.ps1`, "powershell", ""}}},
		{`& .\a.ps1`, "powershell", []Script{{`.\a.ps1`, "powershell", ""}}},
		{`cmd /c job.bat`, "powershell", []Script{{"job.bat", "cmd", ""}}},
		{`bash -c "echo hi"`, "bash", nil},
		{"bash $FILE", "bash", nil},
		{"git status", "bash", nil},
		{"cat setup.sh", "bash", nil},
	} {
		if got := Scripts(Parse(c.line, c.shell), c.shell); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %+v, want %+v", c.line, got, c.want)
		}
	}
}

func TestParseScript(t *testing.T) {
	has := func(cs []Command, n string) bool {
		for _, c := range cs {
			if c.Name == n {
				return true
			}
		}
		return false
	}
	for _, c := range []struct {
		text, shell string
		want        bool
	}{
		{"#!/usr/bin/env bash\nset -e\nif true; then\n  f() { schtasks /create /tn x; }\nfi\n", "", true},
		{"#!/usr/bin/env python3\nschtasks()\n", "", false},
		{"plain text schtasks", "", false},
		{"\ufeff$t = 1\r\nif ($t) {\r\n  $x = schtasks /create `\r\n    /tn x\r\n}\r\n", "powershell", true},
		{"# schtasks /create\nWrite-Host 'run schtasks /create; schtasks'\n", "powershell", false},
		{"@echo off\r\nREM schtasks /create\r\n@schtasks /create /tn x\r\n", "cmd", true},
		{":: schtasks\r\necho don't\r\nschtasks /create\r\n", "cmd", true},
	} {
		if got := has(ParseScript(c.text, c.shell), "schtasks"); got != c.want {
			t.Errorf("%q: %v, want %v", c.text, got, c.want)
		}
	}
}
