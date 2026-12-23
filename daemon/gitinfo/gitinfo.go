// Package gitinfo finds the repository root and current branch for a
// directory by reading .git files directly (no git subprocess on the hot
// path). Results are cached briefly.
package gitinfo

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/agentv-dev/agentv-shield/internal/safepath"
)

type Info struct {
	Root   string // repository root, or the directory itself if not a repo
	Branch string // "" if detached or unknown
}

type entry struct {
	info Info
	at   time.Time
}

var (
	mu    sync.Mutex
	cache = map[string]entry{}
)

const ttl = 2 * time.Second

// maxFile bounds .git and HEAD, which are one short line.
const maxFile = 4 << 10

// Lookup returns repo info for dir.
func Lookup(dir string) Info {
	if dir == "" {
		return Info{}
	}
	mu.Lock()
	if e, ok := cache[dir]; ok && time.Since(e.at) < ttl {
		mu.Unlock()
		return e.info
	}
	mu.Unlock()
	info := lookup(dir)
	mu.Lock()
	if len(cache) > 1024 {
		cache = map[string]entry{}
	}
	cache[dir] = entry{info, time.Now()}
	mu.Unlock()
	return info
}

func lookup(dir string) Info {
	if !safepath.Local(dir) {
		return Info{Root: filepath.Clean(dir)}
	}
	d := filepath.Clean(dir)
	for i := 0; i < 64; i++ {
		g := filepath.Join(d, ".git")
		if fi, err := os.Stat(g); err == nil {
			gitDir := g
			if !fi.IsDir() { // worktree / submodule: "gitdir: <path>"
				if b, err := safepath.ReadSmall(g, maxFile); err == nil {
					s := strings.TrimSpace(string(b))
					if p, ok := strings.CutPrefix(s, "gitdir:"); ok {
						p = strings.TrimSpace(p)
						if !filepath.IsAbs(p) {
							p = filepath.Join(d, p)
						}
						gitDir = p
					}
				}
			}
			return Info{Root: d, Branch: branch(gitDir)}
		}
		parent := filepath.Dir(d)
		if parent == d {
			break
		}
		d = parent
	}
	return Info{Root: filepath.Clean(dir)}
}

func branch(gitDir string) string {
	b, err := safepath.ReadSmall(filepath.Join(gitDir, "HEAD"), maxFile)
	if err != nil {
		return ""
	}
	s := strings.TrimSpace(string(b))
	if ref, ok := strings.CutPrefix(s, "ref: refs/heads/"); ok {
		return ref
	}
	return ""
}
