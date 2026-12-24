package supply

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/agentv-dev/agentv-shield/rules/cmdparse"
)

// Cache lifetimes: facts about an existing package change slowly; a
// missing name may be registered at any moment (which is how
// "slopsquatting" works), and failures are retried soon.
const (
	ttlFound   = 24 * time.Hour
	ttlMissing = time.Hour
	ttlFailed  = 10 * time.Minute
	maxEntries = 5000
	lookupWait = 20 * time.Second
)

// Checker implements pipeline.SupplyChecker.
type Checker struct {
	lookups atomic.Bool // registry/OSV queries on; off = offline checks only

	reg      registry
	path     string
	mu       sync.Mutex
	cache    map[string]entry
	inflight map[string]chan struct{}
	sem      chan struct{}
	dirty    bool
	saveOnce sync.Once
}

type entry struct {
	Facts     facts    `json:"facts"`
	Malicious []string `json:"malicious,omitempty"`
	Vulns     []string `json:"vulns,omitempty"`
	Status    string   `json:"status"` // checked | lookup_failed
	Error     string   `json:"error,omitempty"`
	// NoAdvisories: the malicious-package lookup failed, so ask again soon.
	NoAdvisories bool      `json:"no_advisories,omitempty"`
	At           time.Time `json:"at"`
}

func (e entry) fresh() bool {
	ttl := ttlFound
	switch {
	case e.Status != "checked" || e.NoAdvisories:
		ttl = ttlFailed
	case !e.Facts.Exists:
		ttl = ttlMissing
	}
	return time.Since(e.At) < ttl
}

// New builds a checker caching to cachePath ("" = memory only).
func New(ep Endpoints, cachePath string, lookups bool) *Checker {
	c := &Checker{
		path:     cachePath,
		reg:      registry{ep: ep, hc: &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, MaxIdleConnsPerHost: 4}}},
		cache:    map[string]entry{},
		inflight: map[string]chan struct{}{},
		sem:      make(chan struct{}, 4),
	}
	c.lookups.Store(lookups)
	if cachePath != "" {
		if b, err := os.ReadFile(cachePath); err == nil {
			if json.Unmarshal(b, &c.cache) != nil || c.cache == nil {
				c.cache = map[string]entry{}
			}
		}
	}
	return c
}

// SetLookups turns registry/OSV queries on or off.
func (c *Checker) SetLookups(on bool) { c.lookups.Store(on) }

// Check reports on the packages cmds would install. See
// pipeline.SupplyChecker.
func (c *Checker) Check(cmds []cmdparse.Command, cwd string, wait time.Duration) ([]map[string]any, <-chan struct{}) {
	specs := Parse(cmds)
	if len(specs) == 0 {
		return nil, nil
	}
	var waits []chan struct{}
	for _, s := range specs {
		if ch := c.start(s); ch != nil {
			waits = append(waits, ch)
		}
	}
	var done chan struct{}
	if len(waits) > 0 {
		done = make(chan struct{})
		go func() {
			for _, w := range waits {
				<-w
			}
			close(done)
		}()
		if wait > 0 {
			select {
			case <-done:
			case <-time.After(wait):
			}
		}
	}
	out := make([]map[string]any, 0, len(specs))
	for _, s := range specs {
		out = append(out, c.report(s))
	}
	if done != nil {
		select {
		case <-done:
			return out, nil // everything finished within wait
		default:
		}
		return out, done
	}
	return out, nil
}

// start begins a lookup for s if one is needed, returning a channel that
// closes when it ends (nil if nothing to wait for).
func (c *Checker) start(s Spec) chan struct{} {
	if !c.lookups.Load() || s.Source != "registry" || s.Name == "" {
		return nil
	}
	key := s.Key() + "@" + s.Version
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.cache[key]; ok && e.fresh() {
		return nil
	}
	if ch, ok := c.inflight[key]; ok {
		return ch
	}
	ch := make(chan struct{})
	c.inflight[key] = ch
	go c.lookup(key, s, ch)
	return ch
}

func (c *Checker) lookup(key string, s Spec, ch chan struct{}) {
	defer func() {
		if r := recover(); r != nil {
			slog.Error("supply: lookup panic", "pkg", s.Name, "panic", r)
		}
		c.mu.Lock()
		delete(c.inflight, key)
		c.mu.Unlock()
		close(ch)
	}()
	c.sem <- struct{}{}
	defer func() { <-c.sem }()
	ctx, cancel := context.WithTimeout(context.Background(), lookupWait)
	defer cancel()
	e := entry{At: time.Now(), Status: "checked"}
	var err error
	e.Facts, err = c.reg.lookup(ctx, s)
	if err != nil {
		e.Status, e.Error = "lookup_failed", err.Error()
	} else if e.Facts.Exists && s.Ecosystem != Homebrew {
		e.Malicious, e.Vulns, err = c.reg.advisories(ctx, s)
		if err != nil {
			e.NoAdvisories = true
			slog.Warn("supply: advisory lookup failed", "err", err)
		}
	}
	c.mu.Lock()
	if len(c.cache) >= maxEntries {
		for k, v := range c.cache { // drop stale entries first, then any
			if !v.fresh() || len(c.cache) >= maxEntries {
				delete(c.cache, k)
			}
			if len(c.cache) < maxEntries*9/10 {
				break
			}
		}
	}
	c.cache[key] = e
	c.dirty = true
	c.mu.Unlock()
	c.saveSoon()
}

func (c *Checker) saveSoon() {
	if c.path == "" {
		return
	}
	c.saveOnce.Do(func() {
		go func() {
			for range time.Tick(5 * time.Second) {
				c.mu.Lock()
				if !c.dirty {
					c.mu.Unlock()
					continue
				}
				b, err := json.Marshal(c.cache)
				c.dirty = false
				c.mu.Unlock()
				if err == nil {
					tmp := c.path + ".tmp"
					if os.WriteFile(tmp, b, 0o600) == nil {
						_ = os.Rename(tmp, c.path)
					}
				}
			}
		}()
	})
}

// report is what rules see for one package (details.packages[i]).
func (c *Checker) report(s Spec) map[string]any {
	r := map[string]any{
		"ecosystem": s.Ecosystem, "name": s.Name, "version": s.Version, "source": s.Source,
		"manager": s.Manager, "executes": s.Executes,
		"exists": true, "age_days": -1.0, "version_age_days": -1.0, "weekly_downloads": int64(-1),
		"install_scripts": false, "malicious": []string{}, "vulns": []string{}, "typosquat_of": "", "typosquat_distance": 0,
	}
	if s.Source == "registry" {
		if t, d := Typosquat(s.Ecosystem, s.Name); t != "" {
			r["typosquat_of"], r["typosquat_distance"] = t, d
		}
	}
	switch {
	case s.Source != "registry":
		r["status"] = "not_checked"
		r["note"] = "installed from a " + s.Source + " source, not a registry"
		return r
	case !c.lookups.Load():
		r["status"] = "offline"
		return r
	}
	c.mu.Lock()
	e, ok := c.cache[s.Key()+"@"+s.Version]
	c.mu.Unlock()
	if !ok {
		r["status"] = "pending"
		return r
	}
	r["status"] = e.Status
	if e.Status != "checked" {
		r["note"] = e.Error
		return r
	}
	f := e.Facts
	r["exists"], r["age_days"], r["version_age_days"] = f.Exists, round1(f.AgeDays), round1(f.VersionAgeDays)
	r["weekly_downloads"], r["install_scripts"], r["versions"], r["latest"], r["yanked"] = f.WeeklyDownloads, f.InstallScripts, f.Versions, f.Latest, f.Yanked
	if f.InstallNote != "" {
		r["note"] = f.InstallNote
	}
	if e.NoAdvisories {
		r["note"] = "could not check for known-malicious advisories; will try again"
	}
	if e.Malicious != nil {
		r["malicious"] = e.Malicious
	}
	if e.Vulns != nil {
		r["vulns"] = e.Vulns
	}
	// A heavily used package is not a typosquat whatever its spelling.
	if f.WeeklyDownloads > 50000 {
		r["typosquat_of"], r["typosquat_distance"] = "", 0
	}
	return r
}

func round1(f float64) float64 {
	if f < 0 {
		return -1
	}
	return float64(int(f*10)) / 10
}

// CachePath is where the daemon keeps lookups between restarts.
func CachePath(dataDir string) string { return filepath.Join(dataDir, "supply-cache.json") }
