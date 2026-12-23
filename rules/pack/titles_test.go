package pack

import (
	"io/fs"
	"os"
	"regexp"
	"strings"
	"testing"
)

// Every built-in rule has a plain name in the desktop app, and no name is
// left behind by a rule that is gone.
func TestDesktopNamesEveryRule(t *testing.T) {
	js, err := os.ReadFile("../../desktop/src/common.js")
	if err != nil {
		t.Fatal(err)
	}
	named := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^  "([a-z_]+\.[a-z_]+)": "`).FindAllStringSubmatch(string(js), -1) {
		named[m[1]] = true
	}
	files, _ := fs.Glob(FS, "*.yaml")
	id := regexp.MustCompile(`(?m)^(?:- )?id: *([a-z_.]+)`)
	n := 0
	for _, f := range files {
		b, _ := fs.ReadFile(FS, f)
		for _, m := range id.FindAllStringSubmatch(strings.ReplaceAll(string(b), "\r\n", "\n"), -1) {
			n++
			if !named[m[1]] {
				t.Errorf("rule %s has no name in desktop/src/common.js", m[1])
			}
			delete(named, m[1])
		}
	}
	if n == 0 {
		t.Fatal("no rules found")
	}
	for extra := range named {
		t.Errorf("name for unknown rule %s", extra)
	}
}
