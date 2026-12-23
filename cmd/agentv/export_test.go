package main

import (
	"bytes"
	"testing"

	"github.com/agentv-dev/agentv-shield/daemon/server"
	"github.com/agentv-dev/agentv-shield/event"
)

func TestExportReadsEveryPage(t *testing.T) {
	const total = 2*server.ExportPage + 7
	var out bytes.Buffer
	n, err := exportTo(&out, func(after int64) (p server.Export, err error) {
		for i := after; i < total && len(p.Events) < server.ExportPage; i++ {
			p.Events = append(p.Events, event.Event{})
		}
		if len(p.Events) == server.ExportPage {
			p.Next = after + server.ExportPage
		}
		return p, nil
	})
	if err != nil || n != total || bytes.Count(out.Bytes(), []byte("\n")) != total {
		t.Fatalf("exported %d of %d: %v", n, total, err)
	}
}
