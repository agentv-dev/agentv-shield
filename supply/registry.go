package supply

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Endpoints are the services lookups go to (overridable in tests).
type Endpoints struct {
	Npm, NpmDownloads, PyPI, Crates, GoProxy, RubyGems, Packagist, Homebrew, OSV string
}

// Public are the real registries (APIs verified 2026-12-20).
var Public = Endpoints{
	Npm:          "https://registry.npmjs.org",
	NpmDownloads: "https://api.npmjs.org/downloads/point/last-week",
	PyPI:         "https://pypi.org/pypi",
	Crates:       "https://crates.io/api/v1/crates",
	GoProxy:      "https://proxy.golang.org",
	RubyGems:     "https://rubygems.org/api/v1",
	Packagist:    "https://repo.packagist.org/p2",
	Homebrew:     "https://formulae.brew.sh/api/formula",
	OSV:          "https://api.osv.dev/v1/query",
}

// UserAgent identifies the product only, nothing about the user.
const UserAgent = "agentv/0.1 (package safety check)"

// maxDoc bounds a registry response (full npm documents can be large).
const maxDoc = 48 << 20

var errMissing = errors.New("not found")

// facts is what a registry lookup learned.
type facts struct {
	Exists          bool
	AgeDays         float64 // since the package was first published; -1 unknown
	VersionAgeDays  float64 // of the version that would be installed; -1 unknown
	Versions        int
	WeeklyDownloads int64 // -1 unknown (PyPI publishes none)
	InstallScripts  bool
	InstallNote     string
	Latest          string
	Yanked          bool
}

type registry struct {
	ep Endpoints
	hc *http.Client
}

func (r *registry) get(ctx context.Context, u string, accept string, v any) error {
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", UserAgent)
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	res, err := r.hc.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	switch {
	case res.StatusCode == http.StatusNotFound || res.StatusCode == http.StatusGone:
		return errMissing
	case res.StatusCode != http.StatusOK:
		return fmt.Errorf("%s: HTTP %d", hostOf(u), res.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(res.Body, maxDoc)).Decode(v)
}

func hostOf(u string) string {
	if p, err := url.Parse(u); err == nil {
		return p.Host
	}
	return u
}

func days(t time.Time) float64 {
	if t.IsZero() {
		return -1
	}
	return time.Since(t).Hours() / 24
}

func (r *registry) lookup(ctx context.Context, s Spec) (facts, error) {
	switch s.Ecosystem {
	case Npm:
		return r.npm(ctx, s)
	case PyPI:
		return r.pypi(ctx, s)
	case Crates:
		return r.crates(ctx, s)
	case Go:
		return r.goMod(ctx, s)
	case RubyGems:
		return r.gem(ctx, s)
	case Composer:
		var v map[string]any
		return existsOnly(r.get(ctx, r.ep.Packagist+"/"+strings.ToLower(s.Name)+".json", "", &v))
	case Homebrew:
		var v map[string]any
		return existsOnly(r.get(ctx, r.ep.Homebrew+"/"+url.PathEscape(s.Name)+".json", "", &v))
	}
	return facts{}, errors.ErrUnsupported
}

func existsOnly(err error) (facts, error) {
	f := facts{AgeDays: -1, VersionAgeDays: -1, WeeklyDownloads: -1}
	if err == errMissing {
		return f, nil
	}
	f.Exists = err == nil
	return f, err
}

// npm: the abbreviated document gives versions and hasInstallScript; the
// full document (with publish times) is fetched only for packages with
// few versions, which is where age matters and documents are small.
func (r *registry) npm(ctx context.Context, s Spec) (facts, error) {
	f := facts{AgeDays: -1, VersionAgeDays: -1, WeeklyDownloads: -1}
	name := strings.Replace(s.Name, "/", "%2F", 1)
	var abbr struct {
		DistTags map[string]string `json:"dist-tags"`
		Versions map[string]struct {
			HasInstallScript bool `json:"hasInstallScript"`
		} `json:"versions"`
	}
	if err := r.get(ctx, r.ep.Npm+"/"+name, "application/vnd.npm.install-v1+json", &abbr); err != nil {
		if err == errMissing {
			return f, nil
		}
		return f, err
	}
	f.Exists, f.Versions, f.Latest = true, len(abbr.Versions), abbr.DistTags["latest"]
	ver := s.Version
	if ver == "" {
		ver = f.Latest
	}
	if v, ok := abbr.Versions[ver]; ok && v.HasInstallScript {
		f.InstallScripts, f.InstallNote = true, "runs install scripts (preinstall/install/postinstall)"
	}
	if f.Versions <= 40 {
		var full struct {
			Time map[string]string `json:"time"`
		}
		if r.get(ctx, r.ep.Npm+"/"+name, "", &full) == nil {
			if t, err := time.Parse(time.RFC3339, full.Time["created"]); err == nil {
				f.AgeDays = days(t)
			}
			if t, err := time.Parse(time.RFC3339, full.Time[ver]); err == nil {
				f.VersionAgeDays = days(t)
			}
		}
	}
	var dl struct {
		Downloads int64 `json:"downloads"`
	}
	if r.get(ctx, r.ep.NpmDownloads+"/"+s.Name, "", &dl) == nil {
		f.WeeklyDownloads = dl.Downloads
	}
	return f, nil
}

func (r *registry) pypi(ctx context.Context, s Spec) (facts, error) {
	f := facts{AgeDays: -1, VersionAgeDays: -1, WeeklyDownloads: -1}
	var doc struct {
		Info struct {
			Version string `json:"version"`
		} `json:"info"`
		Releases map[string][]struct {
			PackageType string `json:"packagetype"`
			Upload      string `json:"upload_time_iso_8601"`
			Yanked      bool   `json:"yanked"`
		} `json:"releases"`
	}
	if err := r.get(ctx, r.ep.PyPI+"/"+url.PathEscape(s.Name)+"/json", "", &doc); err != nil {
		if err == errMissing {
			return f, nil
		}
		return f, err
	}
	f.Exists, f.Latest, f.Versions = true, doc.Info.Version, len(doc.Releases)
	var first time.Time
	for _, files := range doc.Releases {
		for _, fl := range files {
			if t, err := time.Parse(time.RFC3339, fl.Upload); err == nil && (first.IsZero() || t.Before(first)) {
				first = t
			}
		}
	}
	f.AgeDays = days(first)
	ver := s.Version
	if ver == "" {
		ver = f.Latest
	}
	files := doc.Releases[ver]
	wheel, yanked := false, len(files) > 0
	var vt time.Time
	for _, fl := range files {
		if fl.PackageType == "bdist_wheel" {
			wheel = true
		}
		if !fl.Yanked {
			yanked = false
		}
		if t, err := time.Parse(time.RFC3339, fl.Upload); err == nil && (vt.IsZero() || t.Before(vt)) {
			vt = t
		}
	}
	f.VersionAgeDays, f.Yanked = days(vt), yanked
	if len(files) > 0 && !wheel {
		f.InstallScripts, f.InstallNote = true, "source distribution only: its build script runs at install"
	}
	return f, nil
}

func (r *registry) crates(ctx context.Context, s Spec) (facts, error) {
	f := facts{AgeDays: -1, VersionAgeDays: -1, WeeklyDownloads: -1}
	var doc struct {
		Crate struct {
			Created string `json:"created_at"`
			Recent  int64  `json:"recent_downloads"` // last 90 days
			Max     string `json:"max_stable_version"`
			Newest  string `json:"newest_version"`
		} `json:"crate"`
		Versions []struct {
			Num     string `json:"num"`
			Created string `json:"created_at"`
			Yanked  bool   `json:"yanked"`
		} `json:"versions"`
	}
	if err := r.get(ctx, r.ep.Crates+"/"+url.PathEscape(s.Name), "", &doc); err != nil {
		if err == errMissing {
			return f, nil
		}
		return f, err
	}
	f.Exists, f.Versions = true, len(doc.Versions)
	f.Latest = firstNonEmpty(doc.Crate.Max, doc.Crate.Newest)
	if t, err := time.Parse(time.RFC3339, doc.Crate.Created); err == nil {
		f.AgeDays = days(t)
	}
	f.WeeklyDownloads = doc.Crate.Recent * 7 / 90
	ver := firstNonEmpty(s.Version, f.Latest)
	for _, v := range doc.Versions {
		if v.Num == ver {
			if t, err := time.Parse(time.RFC3339, v.Created); err == nil {
				f.VersionAgeDays = days(t)
			}
			f.Yanked = v.Yanked
		}
	}
	return f, nil
}

// goEscape applies the module proxy's case encoding (Upper -> !lower).
func goEscape(p string) string {
	var b strings.Builder
	for _, c := range p {
		if c >= 'A' && c <= 'Z' {
			b.WriteByte('!')
			b.WriteRune(c + 32)
		} else {
			b.WriteRune(c)
		}
	}
	return b.String()
}

// goMod resolves a package path to its module by trimming path elements
// (go get example.com/mod/sub/pkg names a package inside a module).
func (r *registry) goMod(ctx context.Context, s Spec) (facts, error) {
	f := facts{AgeDays: -1, VersionAgeDays: -1, WeeklyDownloads: -1}
	parts := strings.Split(s.Name, "/")
	for n := len(parts); n >= 2; n-- {
		mod := strings.Join(parts[:n], "/")
		var info struct {
			Version string `json:"Version"`
			Time    string `json:"Time"`
		}
		u := r.ep.GoProxy + "/" + goEscape(mod) + "/@latest"
		if s.Version != "" {
			u = r.ep.GoProxy + "/" + goEscape(mod) + "/@v/" + goEscape("v"+strings.TrimPrefix(s.Version, "v")) + ".info"
		}
		err := r.get(ctx, u, "", &info)
		if err == errMissing {
			continue
		}
		if err != nil {
			return f, err
		}
		f.Exists, f.Latest = true, info.Version
		if t, err := time.Parse(time.RFC3339, info.Time); err == nil {
			f.VersionAgeDays = days(t)
		}
		if list, err := r.text(ctx, r.ep.GoProxy+"/"+goEscape(mod)+"/@v/list"); err == nil {
			f.Versions = len(strings.Fields(list))
		}
		return f, nil
	}
	return f, nil
}

func (r *registry) text(ctx context.Context, u string) (string, error) {
	req, _ := http.NewRequestWithContext(ctx, "GET", u, nil)
	req.Header.Set("User-Agent", UserAgent)
	res, err := r.hc.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", res.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	return string(b), err
}

func (r *registry) gem(ctx context.Context, s Spec) (facts, error) {
	f := facts{AgeDays: -1, VersionAgeDays: -1, WeeklyDownloads: -1}
	var g struct {
		Version        string `json:"version"`
		VersionCreated string `json:"version_created_at"`
	}
	if err := r.get(ctx, r.ep.RubyGems+"/gems/"+url.PathEscape(s.Name)+".json", "", &g); err != nil {
		if err == errMissing {
			return f, nil
		}
		return f, err
	}
	f.Exists, f.Latest = true, g.Version
	if t, err := time.Parse(time.RFC3339, g.VersionCreated); err == nil {
		f.VersionAgeDays = days(t)
	}
	var vs []struct {
		Number    string `json:"number"`
		Created   string `json:"created_at"`
		Downloads int64  `json:"downloads_count"`
	}
	if r.get(ctx, r.ep.RubyGems+"/versions/"+url.PathEscape(s.Name)+".json", "", &vs) == nil && len(vs) > 0 {
		f.Versions = len(vs)
		times := make([]time.Time, 0, len(vs))
		for _, v := range vs {
			if t, err := time.Parse(time.RFC3339, v.Created); err == nil {
				times = append(times, t)
			}
		}
		sort.Slice(times, func(i, j int) bool { return times[i].Before(times[j]) })
		if len(times) > 0 {
			f.AgeDays = days(times[0])
		}
	}
	return f, nil
}

// advisories asks OSV which advisories cover the package (and version).
// Without a version every advisory is returned, so only malicious-package
// entries (MAL-) are meaningful then.
func (r *registry) advisories(ctx context.Context, s Spec) (mal, vulns []string, err error) {
	q := map[string]any{"package": map[string]string{"name": s.Name, "ecosystem": s.Ecosystem}}
	if s.Version != "" {
		q["version"] = s.Version
	}
	b, _ := json.Marshal(q)
	req, _ := http.NewRequestWithContext(ctx, "POST", r.ep.OSV, bytes.NewReader(b))
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Content-Type", "application/json")
	res, err := r.hc.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("osv: HTTP %d", res.StatusCode)
	}
	var out struct {
		Vulns []struct {
			ID      string   `json:"id"`
			Aliases []string `json:"aliases"`
		} `json:"vulns"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, maxDoc)).Decode(&out); err != nil {
		return nil, nil, err
	}
	for _, v := range out.Vulns {
		isMal := strings.HasPrefix(v.ID, "MAL-")
		for _, a := range v.Aliases {
			if strings.HasPrefix(a, "MAL-") {
				isMal = true
			}
		}
		switch {
		case isMal:
			mal = append(mal, v.ID)
		case s.Version != "":
			vulns = append(vulns, v.ID)
		}
	}
	return mal, vulns, nil
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}
