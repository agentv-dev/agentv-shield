// Package pack embeds the default AgentV Shield rule pack.
package pack

import "embed"

// FS holds the default rules (*.yaml).
//
//go:embed *.yaml
var FS embed.FS
