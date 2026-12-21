package main

import (
	"bytes"
	"os"
	"testing"
)

// The dashboard ships a copy of the rule catalogue; it must match the pack.
// Regenerate: agentv rules list --catalog > dashboard/lib/rules-catalog.json
func TestDashboardCatalogInSync(t *testing.T) {
	want, err := ruleCatalog()
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile("../../dashboard/lib/rules-catalog.json")
	if os.IsNotExist(err) {
		t.Skip("no dashboard in this checkout (public repository)")
	}
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bytes.ReplaceAll(got, []byte("\r\n"), []byte("\n")), want) {
		t.Fatal("dashboard/lib/rules-catalog.json is out of date: run `agentv rules list --catalog > dashboard/lib/rules-catalog.json`")
	}
}
