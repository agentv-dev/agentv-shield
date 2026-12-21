package store

import (
	"runtime"
	"sort"
	"testing"
	"time"

	"github.com/agentv-dev/agentv-shield/event"
)

func TestUnderFilter(t *testing.T) {
	s, err := Open(t.TempDir()+"/e.db", testKey())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	sep, root, other := "/", "/home/dev/my_app", "/home/dev/myXapp"
	if runtime.GOOS == "windows" {
		sep, root, other = `\`, `C:\Users\dev\my_app`, `C:\Users\dev\myXapp`
	}
	add := func(session, ws, target string) {
		e := mkEvent(target, event.Log)
		e.SessionID, e.Workspace = session, ws
		s.Enqueue(e)
	}
	add("a", root, "root")
	add("a", root+sep+"pkg", "sub")
	add("a", "", "llm") // same session, no workspace (e.g. an LLM call)
	add("b", other, "underscore-is-literal")
	add("c", root+"-old", "sibling-prefix")
	s.Flush()

	list := func(under ...string) []string {
		evs, err := s.List(Filter{Under: under, Limit: 50})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, e := range evs {
			got = append(got, e.Target)
		}
		sort.Strings(got)
		return got
	}
	if got := list(root); len(got) != 2 || got[0] != "root" || got[1] != "sub" {
		t.Fatalf("under %s: %v", root, got)
	}
	if got := list(root + sep); len(got) != 2 {
		t.Fatalf("trailing separator: %v", got)
	}
	if runtime.GOOS == "windows" {
		// VS Code reports c:\users\... ; the store has C:\Users\...
		if got := list(`c:\users\DEV\my_app`); len(got) != 2 {
			t.Fatalf("case-insensitive on Windows: %v", got)
		}
	}
	if got := list(root, other); len(got) != 3 {
		t.Fatalf("two folders: %v", got)
	}
	if got := list(); len(got) != 5 {
		t.Fatalf("no filter: %v", got)
	}

	ss, err := s.Sessions(time.Now().Add(-time.Hour), 10, root)
	if err != nil {
		t.Fatal(err)
	}
	if len(ss) != 1 || ss[0].ID != "a" || ss[0].Events != 3 {
		t.Fatalf("sessions under root: %+v", ss)
	}
}
