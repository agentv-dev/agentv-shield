<div align="center">

# 🛡️ AgentV Shield

**Free, open-source antivirus for AI coding agents.**

See everything Claude Code, Copilot, Cursor, Codex and friends do on your machine.<br>
Get warned when they touch your secrets. Stop the truly dangerous before it runs.

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![CI](https://github.com/agentv-dev/agentv-shield/actions/workflows/ci.yml/badge.svg)](https://github.com/agentv-dev/agentv-shield/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/agentv-dev/agentv-shield?include_prereleases)](https://github.com/agentv-dev/agentv-shield/releases)
[![YouTube](https://img.shields.io/badge/YouTube-%40AgentVDev-red?logo=youtube)](https://www.youtube.com/@AgentVDev)

[Quick start](docs/site/quickstart.md) · [How it works](docs/site/how-it-works.md) · [Writing rules](docs/site/rules.md) · [Privacy](docs/site/privacy.md) · [Support the project](#-support-the-project)

<img src="docs/media/demo.gif" alt="AgentV Shield flags a .env read, pauses a curl | sh command from Claude Code, and the user stops it" width="860">

### ▶️ Watch the 2-minute video

<a href="https://www.youtube.com/shorts/MeS1QgtWT9M"><img src="docs/media/video-thumb.jpg" alt="Play the 2-minute AgentV Shield video on YouTube" width="260"></a>

**[Watch on YouTube](https://www.youtube.com/shorts/MeS1QgtWT9M)** · [More videos on our channel](https://www.youtube.com/@AgentVDev)

</div>

---

## Why

AI coding agents now run shell commands, read and write files, install packages and call the network **on your machine, as you**, often hundreds of times a session. Most of the time that's fine. Sometimes an agent:

- reads `~/.aws/credentials` or `.env` and sends it into a prompt,
- runs `curl https://… | sh` it found in a web page or a poisoned README,
- installs a package name it hallucinated (that an attacker registered),
- `rm -rf`s the wrong folder or force-pushes over `main`,
- follows instructions hidden in an MCP tool result or an issue comment.

You wouldn't run unknown software without antivirus. AgentV Shield is that layer for AI agents.

## What it looks like

<img src="docs/media/app-screenshot.png" alt="AgentV Shield desktop app: today's overview with flags and LLM spend, the Action paused dialog for curl | sh, the Sessions list with cost per session, and the Rules list" width="100%">

<sub>Real Claude Code sessions in a demo project: a stopped <code>curl | sh</code>, warnings for a force-push, a made-up package, a secret sent to the LLM and a <code>.env</code> read, plus token spend.</sub>

## What it does

| | |
|---|---|
| 👀 **Sees everything** | Every command, file access, network request, LLM call, MCP tool call and package install, from any agent, attributed to the agent and session that did it. |
| 🔔 **Warns quietly** | Most actions are just logged. Odd ones get a short notification saying *what* happened, *why* it was flagged and *which rule* fired. |
| ⏸️ **Pauses the dangerous** | Turn a rule to *Enforce* and the action waits for **Allow once / Always allow / Stop**. Nothing is ever blocked unless you choose so. |
| 🔐 **Keeps secrets secret** | Secrets are redacted before anything is stored. The local log is encrypted and tamper-evident. Your activity never leaves your machine; only the names of packages being installed are looked up online, which you can turn off. No account, no telemetry. |
| 💸 **Shows the cost** | Tokens and dollars per session, model and agent, from the LLM traffic it already sees. |
| 🧩 **Works with any agent** | Watches the three things every agent ends up doing (processes, files, network). Claude Code hooks, an MCP proxy and `agentv run` add extra context. |
| ⚡ **Invisible** | Hook decisions take well under a millisecond. |

**37 detection rules** out of the box: secrets access and exfiltration, `curl | sh` and other remote code execution, destructive commands, supply-chain checks (hallucinated, brand-new or typo-squatted packages, known-malicious advisories), production access, CI and test tampering, prompt injection, and attempts to disable AgentV Shield itself. Every rule ships with true- and false-positive tests.

## Quick start

Download the latest release for your platform from **[Releases](https://github.com/agentv-dev/agentv-shield/releases)**:

| OS | Recommended download | Install |
|---|---|---|
| Windows | `.msi` (or `install.ps1`) | Run the installer |
| Debian/Ubuntu | `.deb` | `sudo apt install ./agentv_*.deb` |
| Fedora/RHEL | `.rpm` | `sudo dnf install ./agentv-*.rpm` |
| Linux (other) | `.tar.gz` (or `install.sh`) | Run the `install.sh` command below (recommended), or extract and run |
| macOS | `.tar.gz` | Run the `install.sh` command below (recommended) |

Verify before installing: `SHA256SUMS` only covers the `.zip` and `.tar.gz` files, not `.msi`, `.deb`, or `.rpm`. For a covered file, download `SHA256SUMS` with it and check it matches (`sha256sum -c --ignore-missing SHA256SUMS` on Linux, `shasum -a 256 -c SHA256SUMS` on macOS), and check the release signature against the public key in [SECURITY.md](SECURITY.md).

Or install with the script for your platform:

```sh
# macOS / Linux
curl -fsSL https://github.com/agentv-dev/agentv-shield/releases/latest/download/install.sh | sh
```

```powershell
# Windows (PowerShell)
irm https://github.com/agentv-dev/agentv-shield/releases/latest/download/install.ps1 | iex
```

Then:

```sh
agentv doctor                   # is everything running?
agentv setup                    # what can be connected on this machine (changes nothing)
agentv setup claude-code        # add hooks for Claude Code
agentv run -- codex             # supervise any CLI agent
agentv events --severity warn   # what got flagged
```

> **Seeing an "unknown publisher" message?** AgentV Shield is a free project, and code-signing certificates cost money every year, so the programs are not signed yet. [What to do, and how to check your download](docs/site/quickstart.md#1-install). Thank you for understanding!

Full walkthrough: [docs/site/quickstart.md](docs/site/quickstart.md) (about five minutes to your first flag).

## Everything is free

There is no paid tier. Every feature is in this repository under the Apache-2.0 licence:

- the background service, CLI and all detection rules
- Watch **and** Enforce modes, the pause dialog
- the tray app (activity feed, session replay, settings)
- the VS Code extension
- the network gateway (LLM cost, secrets on their way out) and the MCP proxy
- the **self-hosted team dashboard** (signed shared rules, fleet search, cost analytics, weekly risk report, alerts, SIEM export)

## How it works

```
 AI agent ──► Claude Code hooks ─┐
          ──► agentv run ────────┤
          ──► process/file watch ┼──► agentvd ──► rules ──► log · warn · pause
          ──► network gateway ───┤        │
          ──► MCP proxy ─────────┘        └──► encrypted local store ──► tray · VS Code · CLI
```

Every capture layer produces the same event, so rules don't care which layer saw it. Details: [how detection works](docs/site/how-it-works.md), [privacy and data handling](docs/site/privacy.md), [TLS inspection FAQ](docs/site/tls-faq.md), [team deployment](docs/site/enterprise.md), [threat model](docs/THREAT_MODEL.md).

**Honest limits:** an agent running as your user could stop AgentV Shield; that is recorded, but only the optional admin-level sensor can prevent it. Process sampling can miss very short-lived processes. macOS and Linux support is newer than Windows; please report problems.

## Write your own rules

Rules are small YAML files with a [CEL](https://cel.dev) condition and built-in tests:

```yaml
id: myorg.prod_db
description: An agent connected to the production database.
severity: warn
mode: watch
actions: [exec]
when: cmds.exists(c, c.name == "psql" && c.args.exists(a, a.contains("prod-db.internal")))
explain: "{tool} connected to production: {target}"
tests:
  tp: [{tool: Bash, input: {command: "psql -h prod-db.internal -U app"}}]
  fp: [{tool: Bash, input: {command: "psql -h localhost"}}]
```

Put it in the `rules` folder inside AgentV Shield's data folder and run `agentv rules test`. Guide: [docs/site/rules.md](docs/site/rules.md). Good rules are very welcome as pull requests.

## 💜 Support the project

AgentV Shield is built and maintained by an independent developer, and it stays free. If it's useful to you:

- ⭐ **Star this repository**: it's how other developers find it.
- 🔗 **Follow AgentV on LinkedIn**: [linkedin.com/company/145622751](https://www.linkedin.com/company/145622751), for releases and what we learn about agent security.
- ▶️ **Watch AgentV on YouTube**: [youtube.com/@AgentVDev](https://www.youtube.com/@AgentVDev), for demos and walkthroughs.
- ☕ **Buy me a coffee**: [buymeacoffee.com/agentvb](https://buymeacoffee.com/agentvb), a one-off tip that keeps the project going.
- 💜 **Sponsor**: use the *Sponsor* button at the top of this page. Sponsorship pays for maintenance, new agent integrations, testing on more platforms and code-signing certificates.
- 🏢 **Companies**: paid priority support, rollout help, custom detection rules and AI-agent security reviews are available. See [support and services](docs/site/support.md).
- 🧪 **Report false alarms** and contribute rules: every report makes it better for everyone.

## Contributing

Bug reports, false-positive reports, new rules, agent integrations and docs are all welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md). Security issues: please follow [SECURITY.md](SECURITY.md) and report privately.

<details>
<summary>Repository layout and development commands</summary>

| Folder | What |
|---|---|
| `cmd/` | `agentvd` (background service), `agentv` (CLI), `agentv-sensor` (optional Windows kernel sensor) |
| `daemon/` | event pipeline, encrypted store, local APIs, team sync |
| `adapters/` | Claude Code hooks, process and file watchers, ingest client |
| `proxy/` | network gateway with LLM parsing, local CA, MCP proxy |
| `rules/` | rule engine, command parser, default rule pack with fixtures |
| `supply/` | package registry and advisory checks |
| `sensor/` | ETW consumer and agent attribution for the kernel sensor |
| `desktop/` | tray app (Tauri) |
| `vscode/` | VS Code extension |
| `dashboard/` | self-hosted team dashboard (Next.js + PostgreSQL) |
| `deploy/` | Docker Compose, Helm chart, installers and package manifests |
| `tools/` | release builder (signing, SBOMs, notices), site builder, notices generator |

```sh
go test ./...                                   # unit and integration tests
go run ./cmd/agentv rules test                  # rule fixtures and the false-positive budget
go run ./tools/release build -version 0.0.0-dev -only windows/amd64 -out dist
go run ./tools/site -out site-dist              # docs site and landing page
```

Design documents: [how it works](docs/site/how-it-works.md), [decisions](docs/DECISIONS.md), [threat model](docs/THREAT_MODEL.md), [changelog](CHANGELOG.md).

</details>

## Licence

[Apache-2.0](LICENSE). Copyright 2026 The AgentV Shield Authors. Third-party components and their licences are listed in `THIRD_PARTY_NOTICES.txt` in every release.
