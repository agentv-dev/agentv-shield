package main

import (
	"encoding/json"
	"strings"

	"github.com/agentv-dev/agentv-shield/rules/engine"
	"github.com/agentv-dev/agentv-shield/rules/pack"
)

type catalogRule struct {
	ID          string `json:"id"`
	Category    string `json:"category"`
	Description string `json:"description"`
	Severity    string `json:"severity"`
	Mode        string `json:"mode"`
}

// ruleCatalog returns the default rule pack as indented JSON.
func ruleCatalog() ([]byte, error) {
	eng, err := engine.Load(pack.FS, engine.Env{}, nil)
	if err != nil {
		return nil, err
	}
	out := []catalogRule{}
	for _, r := range eng.Rules() {
		cat, _, _ := strings.Cut(r.ID, ".")
		out = append(out, catalogRule{r.ID, cat, r.Description, r.Severity, r.Mode})
	}
	b, err := json.MarshalIndent(out, "", "  ")
	return append(b, '\n'), err
}
