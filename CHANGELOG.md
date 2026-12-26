# Changelog

All notable changes to this project are recorded here. Format follows Keep a Changelog; versions follow SemVer.

## [Unreleased]

### Security
- **Many everyday ways to write a dangerous command got past the rules.** Shield now also sees commands behind options of `sudo`, `nice`, `timeout`, `env` and `xargs`, behind `time`, inside assignments (`X=$(...)`, `export X=$(...)`), `<(...)`, here-documents and text piped into a shell, `find -exec` and `find -delete`, and in PowerShell script blocks, `$x = ...`, `& "program"`, `Start-Process` and `-EncodedCommand`.
- **Downloaded code that runs through a detour is noticed:** `curl ... | gunzip | sh`, `eval "$(curl ...)"`, `python3 -c "$(curl ...)"`, `$r = iwr ...; iex $r.Content`.
- **Files written from the shell are checked like files written with the editor tools:** `echo ... >> ~/.bashrc`, `tee`, `cp`, `mv` and `sed -i` on start-up files, SSH keys, CI configuration, Claude Code's settings and Shield's own folder.
- A command padded with thousands of lines could make some rules give up without a word. They now finish.

### Fixed
- False alarms: `curl ... | python3 -c "..."` and `| node -e "..."` (the download is only read, not run), `rd /s /q folder` on Windows, `cp .env.example .env`, and relative paths after `cd`.
- **Slow and unstable connections:** the install commands and `agentv update` go on where the download stopped, and no longer give up after a fixed time.
- `SHA256SUMS` now lists the `.msi`, `.deb` and `.rpm` files and the install scripts too.
- A stable release now also reaches people who installed a beta or release candidate. Without this, their `agentv update` would have failed once 1.0 is out.

## [0.9.0-rc.1] - 2026-12-24
Release candidate: the version we plan to call 1.0 if nothing serious turns up. **macOS has been built and checked by the compiler, but not yet run on a real Mac**: please report what you find.

### Added
- **macOS support is complete in the code:** an app in `~/Applications` with a menu-bar icon, start at login, restart after a crash, and the same check of who answers a Pause or changes a setting as on Windows and Linux. Until GitHub gives this project a Mac to build on, the download may not include the window; `sh scripts/build-macos.sh` builds and installs everything on your own Mac.
- The window for Linux on ARM64.
- The history now shows which programs were behind a change to your settings ("Changed by").
- `agentv uninstall` also deletes the programs, the PATH entry and the Start menu entry when the install script put them there. `--keep-programs` leaves them.
- `agentv setup` finds VS Code, Cursor and Windsurf on macOS.
- Our tests now install a release, use it and uninstall it, as a new user would.

### Fixed
- **Linux without a keystore (servers, minimal desktops): AgentV Shield could not start on a new machine**, because it tried to save its key before its folder existed.
- Linux: when the keystore was still locked at login, new keys were made, which made older history unreadable. It now waits for the keystore instead.
- **WebSocket connections failed through the gateway.** They now pass through, recorded without their content. OpenAI model calls are asked to use HTTPS instead, so that cost and secrets can still be checked.
- **A package counted as checked for a day when the look-up of known-malicious packages had failed.** It is now retried after 10 minutes, and the entry says that it could not be checked.
- Connecting an agent replaced a settings file that is a symbolic link (dotfiles repositories), and failed on files saved with a byte-order mark.
- Claude Code installed with its own installer was not recognised as an agent on macOS.
- "Replay this session" did nothing for sessions older than a week.
- Team sync hid only the first mention of your home folder in a command, and could crash on some non-Latin text.
- After an update on macOS and Linux, the service is started again through launchd or systemd, so that it keeps being restarted after a crash.

### Security
- Dashboard: alert channels could be pointed at the server's own network with an IPv6 address written in brackets.

### Good to know
- The programs are not code-signed. AgentV Shield is a free project, and certificates cost money every year. The quick start explains the message Windows or macOS may show and how to check your download.

## [0.9.0-beta.4] - 2026-12-23
Security update: closes ways for an agent to switch off its own guard, and tells you when one tries. Everyone on an earlier beta should update.

### Security
- **Windows: an agent could still weaken AgentV Shield from inside a Git Bash script.** Git Bash runs scripts through a helper that exits at once, which hid the agent from the check added in beta.2. A change is now refused when the program that started the request is gone, unless it comes from the tray app. If your own terminal is refused for this reason, use the window or a new PowerShell window.
- **Background and scheduled jobs can no longer weaken AgentV Shield** (Linux, and Task Scheduler on Windows). A process an agent detaches, or runs through cron, hangs directly below the system and used to pass for the user. On Linux, the marker that Claude Code and Gemini CLI give their commands is recognised too.

### Added
- **You are told when an agent tries to weaken AgentV Shield.** A refused change (switching a rule to watch, changing the pause timeout, stopping the service, deleting the history) now shows a notification, counts as a warning and names the agent. Before, it was only written to the log, so an attempt hidden in a script went unnoticed.
- **A warning when an agent sets something to run later:** scheduled tasks, cron and `at` jobs, Windows services, registry Run keys, systemd timers and launchd jobs. Start-up files were already covered. Shell, PowerShell and batch scripts are checked as well when the agent runs them. Raised by a reader of our dev.to article.

### Fixed
- The gateway's request count in the window went back to 0 after a restart. It now shows today's requests from the history.
- The Windows `.msi` is now installed, upgraded and removed for real in our tests.

## [0.9.0-beta.3] - 2026-12-23
The app window is now included, and AgentV Shield recovers by itself when something breaks.

### Added
- **The tray app is now part of the download** (Windows x64, Linux x64). Earlier betas left it out, so an installed copy had no live window, no notifications and no Pause dialog. It starts at login, appears in the Start menu, updates and rolls back with the rest, and is removed by `agentv uninstall`.
- `agentv start` starts everything, `agentv stop` stops it until the next login, and `agentv open` opens the window.
- **It restarts itself.** If the background service crashes or is killed, the tray app starts it again within seconds, at most 5 times in 10 minutes, and tells you.
- **It survives damaged files.** A damaged history is set aside and a new one started; damaged settings go back to the last working copy. The window and `agentv doctor` say what happened.
- Connect or disconnect Claude Code with one click, and turn pausing on for all dangerous actions with one button.
- Delete all recorded activity from Settings, or save it with `agentv export FILE`.
- Problems such as a full disk, a taken gateway port or unusable custom rules are shown in the window.
- `agentv doctor` says when the tray app is missing or not running.

### Changed
- The window uses plain names for rules, agents and results instead of internal codes, groups rules by subject, and has icons and a calmer layout.
- Rules that can only warn no longer show an "enforce" choice that did nothing.
- Costs are labelled as estimates: they come from token counts and list prices.
- Clearer command line: short `agentv help` (everything is in `agentv help all`), suggestions for mistyped commands, and a plain message when AgentV Shield is not running.
- Much lighter on Windows: with one active agent, the background service went from about 47% to 5% of one CPU core (i5-7200U). It reads the process table only when an agent could have started something.
- The window shows how to connect an agent until the first one is seen.
- The privacy page now says plainly that package names are looked up online by default, and how to turn that off.
- The SBOM and third-party notices cover the tray app.

### Fixed
- `agentv events --limit` above 10,000 silently returned 100 events; it now returns 10,000.
- Gateway: when a provider began answering before a prompt had finished uploading, part of the prompt could be lost. The upload now always completes.

### Security
- `agentvd` no longer opens network shares, pipes or devices named by an agent or by a repository's `.git` file. On Windows, opening such a share could send the user's NTLM hash to another computer.
- An agent quitting the tray app is flagged as tampering.
- Build workflows use third-party actions pinned to exact commits.

### Upgrading
Run the install command again: `agentv update` in beta.2 does not know about the tray app and will not add it.

## [0.9.0-beta.2] - 2026-12-23
Security fix, and working install and update commands. Please upgrade from beta.1 with the install command in the README: beta.1 cannot update itself.

### Security
- **An AI agent can no longer switch off its own guard.** A process started by an agent could run `agentv rules mode <rule> watch`, make pauses time out to "allow", or stop the daemon through the local API. These requests are now refused when the caller is an agent or was started by one (Windows and Linux). Use the tray app or your own terminal. `agentv update` and `agentv uninstall` started by an agent cannot stop the running daemon either.
- Every change to settings, rule modes and the allowlist is recorded in the event log, and so is every refused attempt.

### Fixed
- The install commands in the README, quick start and website returned "404 Not Found", because GitHub's "latest" link skips pre-releases.
- `agentv update` had no update address in release builds. It now follows the newest release.
- `beta.10` was ordered before `beta.2` when looking for updates.
- Installing a newer beta from the Windows MSI replaces the old one instead of installing beside it.
- The quick start no longer lists winget, Homebrew and npm, which are not published yet.

## [0.9.0-beta.1] - 2026-12-21
First public pre-release. Windows is the tested platform; macOS and Linux builds are included but have not yet run on real machines. Binaries are signed with the AgentV Shield release key (see SECURITY.md) but not yet code-signed for Windows/macOS, so first runs show an "unknown publisher" warning.

### Changed
- Published at github.com/agentv-dev/agentv-shield.
- npm package renamed to `agentv-shield` (platform packages under `@agentv-shield`); the command is still `agentv`.
- CI moved to Node 24; VS Code extension packaging moved to vsce 4.1.1 (no known advisories).
- **AgentV Shield is free and open source under Apache-2.0.** `LICENSE` and `NOTICE` added and shipped in every download and package; every feature is free.
- README rewritten; website reworked (open source, sponsor, support and services for companies; the demo-request form is removed); new support page; `.github/FUNDING.yml` template.
- Launch playbook and guide rewritten for an open-source launch funded by sponsorships and services.
- Project overview document (kept with the maintainers' planning notes).
- Renamed to **AgentV Shield**: commands `agentv`, `agentvd`, `agentv-sensor`; module `github.com/agentv-dev/agentv-shield`; `AGENTV_*` environment variables; new data folder and keystore names.
- Release workflow can publish to a separate public downloads repository (`RELEASES_REPO`) while the source repository stays private.

### Fixed
- MCP stdio proxy: a wait-group race could skip scanning the last tool result at shutdown.
- Cross-platform test fixes for Linux and macOS (sensor, team sync, supply-chain test race).
- Reading a file through input redirection (`wc -l < .env`) is now flagged like any other read of a secrets file (found in a real Claude Code session).
- Process watch no longer records the Claude desktop app's own helper processes as agent commands.
- The tray app's caller check accepted only lower-case names, so the macOS/Linux "AgentV Shield" app would have been refused.

### Security
- Accepting an invitation with an existing account no longer signs it in without its second factor.
- `agentv uninstall` from a non-default data folder no longer removes the main install's user-wide hooks and MCP wrappers (needs `--global`).
- Dashboard: rate limits on sign-in, setup, invites and device enrolment could be bypassed by setting `X-Real-IP` or the leftmost `X-Forwarded-For` entry. Client headers are now trusted only with `TRUST_PROXY=N`, and only the entry the trusted proxy appended.

### Added — launch preparation
- Dashboard two-step sign-in (authenticator app codes, RFC 6238) with ten one-time recovery codes; codes work once; 5 tries per sign-in.
- Dashboard personal data: "Download my data" (JSON), delete my account, delete organisation (owners), delete a device with all its events (admins). Risky deletions ask for the password and, when on, a code.
- `SECURITY.md` (private reporting, response times, safe harbour), `CONTRIBUTING.md` (DCO sign-off), `CODE_OF_CONDUCT.md`, issue and pull-request templates.
- `tools/notices`: third-party licence notices for Go binaries, npm and Rust dependencies; release archives and npm packages now ship `THIRD_PARTY_NOTICES.txt`; CI fails on GPL/AGPL dependencies.
- Launch review, guide and launch playbook (maintainers' planning notes).

### Added — Milestone 7
- Process watch: CLI agents started normally are found and their process trees recorded (no wrapper needed).
- File watch: changes to credential folders, shell start-up files and AgentV Shield's data while an agent runs (attribution marked inferred).
- `agentv-sensor` (Windows, optional, admin): kernel process and file events through ETW, filtered to agent processes and sensitive paths.
- Signed releases for 6 platforms with SBOM and checksums (`tools/release`); signed update channel; `agentv update` and `update --rollback`.
- Installers: PowerShell and shell install scripts, Homebrew formula, winget manifests, `.deb`/`.rpm`, `.msi`, npm wrapper; release workflow.
- `agentv uninstall` (`--dry-run`, `--purge`, `--project`).
- Custom rules in `<data dir>/rules/*.yaml`; `rules test --dir`; doctor checks for process watch, updates and custom rules.
- Docs site (quick start, how detection works, rule authoring, privacy, enterprise deployment, TLS FAQ) and landing page (`tools/site`).

### Changed — Milestone 7
- `eval` and nested shell strings are unwrapped before rules run.
- The local admin API has `POST /v1/shutdown` (admin token) for update and uninstall.

### Fixed — Milestone 7
- CLI agents launched through `node` or `python` with Windows paths were not recognised.
- `uninstall --purge` failed while the daemon still held the database open.
### Added — Milestone 6
- Team dashboard (`dashboard/`): organisations, members and roles, invitations, enrolment tokens, devices, fleet event search with CSV export, session timelines, weekly risk report (print to PDF), spend and waste analytics, signed policy editor with history, alert channels (Slack, Microsoft Teams, email, webhook, Splunk HEC, Datadog Logs), weekly report delivery, audit log, retention, health endpoint.
- `agentv team join|status|leave`: connect a device to a dashboard; the daemon uploads metadata in the background and applies the organisation's signed policy.
- `agentv rules list --catalog`.
- Self-hosting: Dockerfile, Docker Compose (`deploy/compose/`) and a Helm chart (`deploy/helm/agentv-dashboard`).

### Changed — Milestone 6
- Rules set by an organisation policy override local modes and cannot be changed locally; `rules list` marks them "(org)".

### Fixed — Milestone 6
- The CLI reported the daemon as unreachable when it answered `202 Accepted`.

### Added — Milestone 5
- VS Code extension (`vscode/`): status bar, Agent sessions view with step-by-step timelines and per-session tokens and cost, flagged-only filter, notifications for flagged actions in the workspace (rate-limited, configurable), flagged file reads and edits in the Problems panel, event details, link to the AgentV Shield app. Packaged as a `.vsix`.
- `agentv ide-bridge`: read-only link for IDE extensions (no token in the editor).
- `under=` filter on the local API's events and sessions (a folder and its subfolders).

### Changed — Milestone 5
- Model calls seen by the gateway are linked to their agent session and workspace (Claude Code's current request metadata, and sessions started with `agentv run`), so sessions show their token use and cost.

### Fixed — Milestone 5
- `agentv unsetup claude-code` now also removes the gateway variables written by `setup --gateway`.

### Added — Milestone 4
- `agentv run -- <command>`: supervises any CLI agent; records every process it starts (command line, exit code), routes its traffic through the gateway, evaluates the launched command.
- MCP proxy: `agentv mcp wrap` (stdio), `agentv mcp http` (Streamable HTTP, loopback), `agentv mcp install|uninstall --config FILE` with backup and dry run. Tool calls are judged before they reach the server; results and tool descriptions are scanned for prompt injection.
- Prompt-injection detection for web pages, files, command output and MCP results (scanned in memory, never stored); a likely injection marks the session for 30 minutes.
- Supply-chain checks for npm, pnpm, yarn, bun, pip, uv, pipx, poetry, cargo, go, gem, composer and brew installs: missing (hallucinated) names, packages under 14 days old, low downloads, install scripts, look-alike names, URL/git installs, OSV malicious-package and vulnerability advisories. Cached; Settings → Package checks turns registry lookups off.
- 21 new rules (36 in total, all Watch): supply chain, prompt injection, disk-erasing tools, database drops, infrastructure teardown, Kubernetes deletes outside local clusters, production access (configurable `prod_patterns`), weakened tests, disabled checks and `--no-verify`, very large edits, run-after-download, DNS exfiltration, credential dumping; broader self-protection.
- `POST /v1/ingest` on the local hook port for AgentV Shield's own capture layers.

### Changed — Milestone 4
- File-edit content is no longer stored with events (sizes and line counts only).
- The same finding reported by two capture layers within 20 s raises one warning.
- Rule evaluation about 2× faster (regexes precompiled).

### Fixed — Milestone 4
- `scripts/bench.ps1` failed when a test wrote warnings to stderr (Windows PowerShell 5.1).

### Security — hardening pass
- Pause decisions accepted only from the tray app installed next to `agentvd`; CLI and tray verify the admin pipe belongs to their own user.
- Pause dialog: stray keystrokes can only Stop (Alt+A / Alt+W to allow), 1 s input guard per prompt.
- Empty hook/admin tokens are refused; oversized hook payloads are recorded as uninspected.
- `golang.org/x/text` upgraded to v0.41.0 (GO-2026-6629, GO-2026-5970).

### Fixed — hardening pass
- Held actions are released to the agent's own prompt when the tray quits or the daemon stops (previously waited for the timeout).
- Race between a late answer and the pause timeout; failed always-allow saves were silent; "this rule in this workspace" outside a repository matched everywhere.
- Store: failed writes are retried; enqueue after shutdown no longer panics.
- Gateway: parser panics are contained per request; request buffering is capped (16 MB each, 64 MB total).
- Tray: second launch no longer adds a second tray icon; failed decisions no longer close the dialog; `hidden` elements no longer shown by layout CSS; activity table columns stay on screen.

### Added — hardening pass
- Event retention (default 90 days) with a verifiable chain anchor; Settings → History.
- Daemon log file with rotation (`<data dir>/logs/agentvd.log`).
- Tray: offline banner, Ctrl+1…5, tray-menu shortcuts, unseen-flag count, rule search, empty/loading/error states, confirmations, copy target, event → session timeline.
- CI workflow (`.github/workflows/ci.yml`) and `.gitleaks.toml`.

### Added — Milestone 3
- Desktop tray app (`desktop/`, Tauri 2): tray icon and menu, Overview, live Activity feed with filters and details, Sessions with step-by-step replay, Rules (Watch/Enforce per rule), Settings (pause timeout and action, trusted domains, TLS bypass, always-allowed list, CA install/uninstall, privacy statement).
- Pause dialog: holds Enforce-mode pause actions until Stop / Allow once / Always allow (keys S/Esc, A, W), with a countdown and configurable timeout action.
- Native Windows notifications for warnings, rate-limited (one per 8 s, "+N more").
- Daemon event broker and pending-decision queue; admin endpoints `/v1/stream`, `/v1/pending`, `/v1/decide`, `/v1/sessions`, `/v1/allowlist`, `/v1/settings`, `/v1/rules/{id}/mode`.
- Signed always-allow list (`allowlist.json`, HMAC per entry).
- CLI: `agentv rules mode`, `agentv ui-info`; `status` shows connected UI clients; `doctor` checks the PreToolUse timeout covers the pause timeout.
- `scripts/demo-m3.ps1`.

### Changed — Milestone 3
- `setup claude-code` writes the PreToolUse hook timeout as pause timeout + 15 s.
- Hook server write timeout raised to 610 s so held responses are not cut off.

### Added — Milestone 2
- Local HTTP(S) gateway on 127.0.0.1:47822 (`proxy/gateway`): CONNECT tunnelling, TLS inspection for LLM provider hosts, metadata-only fallback for pinned clients, agent attribution from the proxy username.
- Local CA (`proxy/ca`): name-constrained to LLM provider domains, key sealed with a keystore secret; `agentv ca status|path|install|uninstall|rotate`.
- LLM parsing (`proxy/llm`): Anthropic Messages, OpenAI Chat Completions and Responses, Gemini, Ollama; JSON, SSE and NDJSON; token usage incl. cache reads/writes and reasoning tokens.
- Price table `proxy/llm/prices.yaml` (2026-12-20) with cache, fast-mode, long-context and US-geo rules; cost per call and per model in `agentv status`.
- Destination categories (`proxy/netcat`) and first-seen host tracking (keyed hashes, no plaintext history).
- Rules: `secrets.egress_llm`, `secrets.egress`, `exfil.paste_site_upload`, `exfil.unknown_domain_upload`, `exfil.raw_ip_upload`.
- `agentv setup` (detect agents/IDEs), `setup claude-code --gateway`, `setup env` (incl. a Python CA bundle); gateway and CA checks in `doctor`; Go runtime memory in `status`.
- Demo `scripts/demo-m2.ps1`; gateway TTFB benchmark.
### Changed
- SQLite tuned for memory (1 MB page cache, no mmap, 2 connections); daemon sets a 24 MB Go soft memory limit unless `GOMEMLIMIT` is set.
- A rule that errors during evaluation now fails `agentv rules test`.
### Fixed — found in live gateway runs
- Network rules errored on hook-originated `net_request` events (WebFetch) that lack gateway fields.
- Non-model calls to provider hosts were recorded as `llm_call`.
- Python clients sent no proxy username (attribution lost): proxy URL now includes a placeholder password.
- Requests the agent abandoned (e.g. on exit) were recorded as 502 upstream errors.

### Fixed — found in the real Claude Code acceptance run
- `SessionStart` was never recorded: Claude Code doesn't accept http hooks for it; now a command hook (`agentv hook claude-code`).
- First event of each kind could take ~100 ms in a fresh daemon; the engine is now warmed at startup.
### Added
- Slow-decision / slow-request diagnostics (> 5 ms), hook connection/request counters in `status --json`.

### Added — Milestone 1
- `agentvd` daemon: hook ingest on 127.0.0.1:47821 (bearer token, browser-Origin and Host guards), admin API on a per-user named pipe (Windows) / 0600 Unix socket.
- Event schema v1 (`event/`), with lifecycle action types `session_start`, `session_end`, `user_prompt`, `config_change`, `tool_other`.
- Secret redactor: 18 detectors (provider keys, private keys, JWTs, connection strings, generic key=value with entropy), fingerprints for correlation.
- Shell command parser (bash via mvdan.cc/sh, PowerShell tokenizer), unwrapping sudo/env/timeout and nested `sh -c`.
- CEL-based rule engine and 10 default rules in Watch mode, each with true/false-positive fixtures; benign-command false-positive budget test.
- Encrypted SQLite store (AES-256-GCM, OS keystore key) with a tamper-evident hash chain.
- Claude Code adapter: `http` hooks for PreToolUse, PostToolUse, PostToolUseFailure, UserPromptSubmit (metadata only), SessionStart, SessionEnd, ConfigChange.
- CLI `agentv`: status, events, doctor, setup/unsetup claude-code, rules list/test, verify, daemon, service install/uninstall.
- Benchmarks and `scripts/bench.ps1`; demo `scripts/demo-m1.ps1`.

### Added — Phase 0
- `docs/THREAT_MODEL.md`, `docs/DECISIONS.md`.
