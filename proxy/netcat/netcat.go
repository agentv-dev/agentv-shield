// Package netcat classifies destination hosts for the exfiltration rules.
// Lists are deliberately small and conservative; org policy can extend them.
package netcat

import (
	"net"
	"strings"

	"github.com/agentv-dev/agentv-shield/proxy/llm"
)

// Category of a destination host.
const (
	LLM     = "llm"
	Paste   = "paste"   // paste bins, anonymous file drops, request catchers, tunnels
	Known   = "known"   // package registries, code hosts, OS/IDE vendors, telemetry
	Local   = "local"   // loopback / private network
	RawIP   = "raw_ip"  // public IP literal, no hostname
	Unknown = "unknown" // everything else
)

var paste = []string{
	"pastebin.com", "paste.ee", "hastebin.com", "ghostbin.co", "dpaste.org", "dpaste.com", "paste.rs", "rentry.co",
	"termbin.com", "ix.io", "sprunge.us", "0x0.st", "transfer.sh", "file.io", "tmpfiles.org", "bashupload.com",
	"temp.sh", "gofile.io", "catbox.moe", "litterbox.catbox.moe", "anonfiles.com", "filebin.net", "send.vis.ee", "oshi.at",
	"webhook.site", "requestbin.com", "pipedream.net", "hookbin.com", "beeceptor.com", "requestcatcher.com",
	"interact.sh", "oast.fun", "oast.live", "oast.me", "oast.pro", "oast.site", "oast.online", "burpcollaborator.net",
	"ngrok.io", "ngrok-free.app", "ngrok.app", "trycloudflare.com", "loca.lt", "serveo.net", "localhost.run",
	"discord.com/api/webhooks", "hooks.slack.com",
}

var known = []string{
	// code hosts and registries
	"github.com", "githubusercontent.com", "githubassets.com", "gitlab.com", "bitbucket.org",
	"registry.npmjs.org", "npmjs.com", "yarnpkg.com", "pypi.org", "pythonhosted.org", "crates.io", "static.crates.io",
	"proxy.golang.org", "sum.golang.org", "golang.org", "go.dev", "rubygems.org", "packagist.org", "nuget.org",
	"docker.io", "docker.com", "ghcr.io", "quay.io", "gcr.io", "pkg.dev", "maven.org", "gradle.org", "jsdelivr.net", "unpkg.com",
	"deno.land", "jsr.io", "bun.sh", "nodejs.org", "rust-lang.org",
	// vendors / IDEs / agents
	"anthropic.com", "claude.ai", "claude.com", "openai.com", "chatgpt.com", "microsoft.com", "visualstudio.com", "vsassets.io",
	"vscode-cdn.net", "vscode.dev", "azure.com", "windows.net", "cursor.sh", "cursor.com", "codeium.com", "windsurf.com",
	"google.com", "googleapis.com", "gstatic.com", "apple.com", "ubuntu.com", "debian.org", "fedoraproject.org",
	// telemetry commonly used by agents/IDEs
	"sentry.io", "statsig.com", "statsigapi.net", "datadoghq.com", "segment.io", "honeycomb.io",
}

// Classify returns the category for host (optionally host:port).
func Classify(host string) string {
	h := strings.ToLower(host)
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	h = strings.Trim(strings.TrimSuffix(h, "."), "[]")
	if ip := net.ParseIP(h); ip != nil {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
			return Local
		}
		return RawIP
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") || strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".internal") {
		return Local
	}
	if _, ok := llm.IsLLMHost(h); ok {
		return LLM
	}
	if within(h, paste) {
		return Paste
	}
	if within(h, known) {
		return Known
	}
	return Unknown
}

// PathCategory refines the category with the request path (e.g. Discord
// webhooks live under a general-purpose host).
func PathCategory(host, path string) string {
	c := Classify(host)
	h := strings.ToLower(host)
	p := strings.ToLower(path)
	if (strings.HasSuffix(h, "discord.com") || strings.HasSuffix(h, "discordapp.com")) && strings.HasPrefix(p, "/api/webhooks") {
		return Paste
	}
	return c
}

func within(h string, list []string) bool {
	for _, d := range list {
		if strings.Contains(d, "/") {
			continue
		}
		if h == d || strings.HasSuffix(h, "."+d) {
			return true
		}
	}
	return false
}
