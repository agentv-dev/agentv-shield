package engine

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing/fstest"
)

// MaxUserRuleFiles bounds the custom rule folder.
const MaxUserRuleFiles = 64

// WithUserRules returns the built-in pack plus the *.yaml files in dir (if
// it exists), as one file system for Load. Custom rules may only add
// detections: a rule id that already exists is an error at Load.
func WithUserRules(pack fs.FS, dir string) (fs.FS, int, error) {
	out := fstest.MapFS{}
	files, err := fs.Glob(pack, "*.yaml")
	if err != nil {
		return nil, 0, err
	}
	for _, f := range files {
		b, err := fs.ReadFile(pack, f)
		if err != nil {
			return nil, 0, err
		}
		out["pack-"+f] = &fstest.MapFile{Data: b}
	}
	user, _ := filepath.Glob(filepath.Join(dir, "*.yaml"))
	if len(user) > MaxUserRuleFiles {
		return nil, 0, fmt.Errorf("%s: more than %d rule files", dir, MaxUserRuleFiles)
	}
	for _, f := range user {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, 0, err
		}
		out["user-"+filepath.Base(f)] = &fstest.MapFile{Data: b}
	}
	return out, len(user), nil
}
