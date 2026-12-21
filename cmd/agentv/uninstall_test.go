package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A non-default install must not touch the user-wide MCP configs.
func TestMCPCandidatesUserWide(t *testing.T) {
	home, _ := os.UserHomeDir()
	proj := t.TempDir()
	for _, userWide := range []bool{true, false} {
		got := mcpConfigCandidates([]string{proj}, userWide)
		inHome := false
		for _, p := range got {
			if strings.HasPrefix(p, filepath.Join(home, ".claude.json")) {
				inHome = true
			}
		}
		if inHome != userWide {
			t.Fatalf("userWide=%v: ~/.claude.json listed=%v (%v)", userWide, inHome, got)
		}
		if got[len(got)-3] != filepath.Join(proj, ".mcp.json") {
			t.Fatalf("project config missing: %v", got)
		}
	}
}
