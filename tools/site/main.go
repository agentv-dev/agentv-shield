// Command site builds the static website: the landing page and the docs
// (docs/site/*.md) into one folder that any static host can serve.
//
//	go run ./tools/site -out site-dist [-repo https://…] [-sponsor https://…] [-contact email]
package main

import (
	"bytes"
	"embed"
	"flag"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/extension"
)

//go:embed templates/*.html templates/site.css
var tmplFS embed.FS

type page struct {
	Slug, Title string
	Body        template.HTML
}

var order = []string{"quickstart", "how-it-works", "rules", "privacy", "enterprise", "tls-faq", "support"}

func main() {
	src := flag.String("docs", "docs/site", "Markdown docs")
	out := flag.String("out", "site-dist", "output folder")
	repo := flag.String("repo", "https://github.com/agentv-dev/agentv-shield", "source repository (GitHub link and star button)")
	download := flag.String("download", "", "download link (default: <repo>/releases/latest)")
	sponsor := flag.String("sponsor", "", "sponsorship page, e.g. https://github.com/sponsors/NAME (empty: hidden)")
	contact := flag.String("contact", "", "email for support and consulting enquiries (empty: hidden)")
	flag.Parse()
	if *download == "" {
		*download = strings.TrimRight(*repo, "/") + "/releases/latest"
	}
	if err := build(*src, *out, site{Repo: *repo, Download: *download, Sponsor: *sponsor, Contact: *contact}); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

var h1 = regexp.MustCompile(`(?m)^# (.+)$`)

// site holds the links the pages show.
type site struct{ Repo, Download, Sponsor, Contact string }

func build(src, out string, cfg site) error {
	for name, u := range map[string]string{"-repo": cfg.Repo, "-download": cfg.Download, "-sponsor": cfg.Sponsor} {
		if u != "" && !strings.HasPrefix(u, "https://") {
			return fmt.Errorf("%s must be an https link", name)
		}
	}
	if cfg.Contact != "" && (!strings.Contains(cfg.Contact, "@") || strings.ContainsAny(cfg.Contact, " <>\"?&")) {
		return fmt.Errorf("-contact must be a plain email address")
	}
	md := goldmark.New(goldmark.WithExtensions(extension.GFM)) // raw HTML in Markdown is escaped (no WithUnsafe)
	files, _ := filepath.Glob(filepath.Join(src, "*.md"))
	pages := map[string]page{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		slug := strings.TrimSuffix(filepath.Base(f), ".md")
		title := slug
		if m := h1.FindSubmatch(b); m != nil {
			title = string(m[1])
		}
		var buf bytes.Buffer
		if err := md.Convert(b, &buf); err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		pages[slug] = page{Slug: slug, Title: title, Body: template.HTML(buf.String())} // #nosec: goldmark escapes raw HTML
	}
	var nav []page
	for _, s := range order {
		if p, ok := pages[s]; ok {
			nav = append(nav, p)
			delete(pages, s)
		}
	}
	rest := []string{}
	for s := range pages {
		rest = append(rest, s)
	}
	sort.Strings(rest)
	for _, s := range rest {
		nav = append(nav, pages[s])
	}

	t, err := template.New("site").Funcs(template.FuncMap{"dict": func(kv ...any) map[string]any {
		m := map[string]any{}
		for i := 0; i+1 < len(kv); i += 2 {
			k, _ := kv[i].(string)
			m[k] = kv[i+1]
		}
		return m
	}}).ParseFS(tmplFS, "templates/*.html")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(out, "docs"), 0o755); err != nil {
		return err
	}
	css, _ := tmplFS.ReadFile("templates/site.css")
	if err := os.WriteFile(filepath.Join(out, "site.css"), css, 0o644); err != nil {
		return err
	}
	write := func(path, name string, data any) error {
		var buf bytes.Buffer
		if err := t.ExecuteTemplate(&buf, name, data); err != nil {
			return err
		}
		return os.WriteFile(path, buf.Bytes(), 0o644)
	}
	if err := write(filepath.Join(out, "index.html"), "landing.html", map[string]any{"S": cfg, "Download": cfg.Download, "Nav": nav}); err != nil {
		return err
	}
	for _, p := range nav {
		if err := write(filepath.Join(out, "docs", p.Slug+".html"), "doc.html", map[string]any{"Page": p, "Nav": nav, "Download": cfg.Download, "S": cfg}); err != nil {
			return err
		}
	}
	if len(nav) > 0 {
		if err := write(filepath.Join(out, "docs", "index.html"), "doc.html", map[string]any{"Page": nav[0], "Nav": nav, "Download": cfg.Download, "S": cfg}); err != nil {
			return err
		}
	}
	fmt.Printf("built %d docs pages and the landing page into %s\n", len(nav), out)
	return nil
}
