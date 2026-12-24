# Architecture Decision Records

Format: ID · date · status · decision · why · consequences.

## D-001 · 2026-12-20 · Proposed — Go for daemon, CLI, proxy and rule engine
Single static binaries for 6 OS/arch targets, strong stdlib networking/TLS, low memory. Desktop (Tauri/Rust) and web (TypeScript) are separate packages talking to the daemon over the local API.

## D-002 · 2026-12-20 · Proposed — Claude Code integration via `http` hooks to a loopback ingest port
Claude Code supports `type: "http"` hooks (verified in current docs). A POST to a warm daemon avoids per-call process spawn (10–40 ms on Windows) and meets the < 5 ms budget. `command` hook (`agentv hook`) kept as a fallback. The ingest port is loopback-only, token-authenticated and **write-only**; the admin API is on a named pipe / Unix socket.

## D-003 · 2026-12-20 · Proposed — In Watch mode the hook returns no decision
Returning `allow` would bypass Claude Code's own permission prompts. AgentV Shield must never weaken the agent's existing controls, so non-blocking outcomes return an empty response and the agent's normal flow continues.

## D-004 · 2026-12-20 · Accepted (with plan approval) — Encryption at rest
Pure-Go SQLite (`modernc.org/sqlite`, no cgo) + AES-256-GCM sealing of target/details/explanations, event id as AAD, key in the OS keystore (`zalando/go-keyring`; 0600 file fallback reported by `doctor`). Plaintext columns: timestamps, agent, session, workspace path, action type, severity, rule ids, decision. Alternative rejected for now: SQLCipher (cgo + per-target C toolchains).

## D-005 · 2026-12-20 · Proposed — CEL for rule conditions
Declarative YAML for structure; `google/cel-go` for `when` expressions. Sandboxed, non-Turing-complete, precompiled, fast. No user-supplied code executes in the daemon.

## D-006 · 2026-12-20 · Proposed — Gateway is opt-in per agent, not system-wide
Env/CA injection is scoped to the agents `setup` configures. OS trust-store CA install only for apps that require it, after explicit consent.

## D-007 · 2026-12-20 · Proposed — OS-level capture in a separate optional privileged sensor
ES / eBPF / ETW need elevated privilege (fanotify unprivileged mode gives no PIDs for other processes). Keep `agentvd` user-level; the sensor only emits events to it.

## D-008 · 2026-12-20 · Proposed — MCP proxy supports spec 2025-11-25 and 2026-07-28
2026-07-28 removed sessions/initialize/resumability; both are in the wild.

## D-010 · 2026-12-20 · Accepted — Watch-mode "pause" rules are stored as warn + `would_pause`
Keeps Watch strictly non-blocking while showing what Enforce would have done (the basis for the weekly report).

## D-011 · 2026-12-20 · Accepted — Latency measured with QueryPerformanceCounter on Windows
Go's monotonic clock on Windows follows the system timer resolution (sub-ms latencies read as 0 or ~10 ms). `internal/hrtime` is used for `decision_latency_ms` and benchmarks.

## D-012 · 2026-12-20 · Accepted — Own secret patterns, not vendored gitleaks
Avoids a licensing/attribution decision before the licence is chosen; 18 detectors + entropy, covered by TP/FP tests. Revisit after licensing.

## D-013 · 2026-12-20 · Accepted — SessionStart uses a command hook
Claude Code 2.1.353 logs "HTTP hooks are not supported for SessionStart". That one event is registered as an exec-form command hook (`agentv hook claude-code`, no shell), which relays stdin to the daemon and always exits 0. All other events stay on `http` hooks for latency.

## D-014 · 2026-12-20 · Accepted — Warm the rule engine at daemon start
The first real event of each kind took 93–131 ms in the live daemon (not reproducible in-process). Evaluating one synthetic event per action type at startup removed it (live max 1.03 ms afterwards). Decisions over 5 ms are logged with a stage breakdown.

## D-015 · 2026-12-20 · Accepted — Name-constrained gateway CA
The local CA carries critical X.509 name constraints listing only the LLM provider domains it inspects (plus any the user adds and then rotates). A stolen CA key cannot mint certificates for banks, GitHub or anything else that clients would accept. Creating an unconstrained CA is refused in code. Trade-off: inspecting a new domain needs `agentv ca rotate` and re-trust.

## D-016 · 2026-12-20 · Accepted — Gateway is Watch-only in M2
The gateway records and flags but never blocks or holds requests. Holding a streaming LLM request needs the Pause UI (M3) to be useful; blocking without it would break agents silently.

## D-017 · 2026-12-20 · Accepted — Stream first, parse after
Request bodies stream upstream through a bounded tee (32 MB copy cap); request parsing, pricing and secret scanning run after the exchange on a goroutine. Response bytes are written and flushed before the parser sees them. Measured cost: +0.12 ms TTFB on small requests, +1.5 ms on 80 KB requests. Consequence: the gateway cannot block on content in this design; enforcement in M3 will need a pre-send scan for the hosts in Enforce mode only.

## D-018 · 2026-12-20 · Accepted — Strip Accept-Encoding on LLM requests
LLM API requests are forwarded without `Accept-Encoding` so responses arrive uncompressed and can be parsed without decompressing. Loopback bandwidth is free; upstream size grows slightly for JSON/SSE.

## D-019 · 2026-12-20 · Accepted — Pinned clients fall back to tunnelling
If a client rejects the gateway's certificate, the host is tunnelled (metadata only: host, bytes, timing) for 10 minutes and the event says why (`metadata_reason`, `tls_inspection_failed`). Agents keep working; the UI is honest about what was not inspected.

## D-020 · 2026-12-20 · Accepted — Agent attribution via proxy username
`agentv setup` writes `http://<agent>:x@127.0.0.1:47822`. The username names the agent; the placeholder password exists only because Python's urllib sends proxy credentials only when both parts are present. It is not a secret and is not checked: any local process can claim any name (accepted; recorded in the threat model).

## D-021 · 2026-12-20 · Accepted — Tray talks to the daemon over the admin pipe
The tray app runs `agentv ui-info` to learn the admin endpoint and token, then speaks HTTP/1.0 over the per-user named pipe (Unix socket elsewhere). No new listening port. The webview never sees the token: it calls a short list of Rust commands, and only allow-listed API paths are forwarded.

## D-022 · 2026-12-20 · Accepted — Pause holds the PreToolUse hook; Allow does not override the agent
A pause is a held hook response. Stop answers `deny`. Allow once / Always allow answer with **no decision**, so the agent's own permission prompts and rules still apply — AgentV Shield only ever removes its own hold, never grants extra permission. With no tray connected, the hook answers `ask`, so Claude Code's own prompt is the fallback. Timeout action is configurable (default stop in Enforce).

## D-023 · 2026-12-20 · Accepted — Signed "always allow" entries
Stored in `allowlist.json`, each entry HMAC-SHA256-signed with a keystore secret. Scope is either the exact target or the rule within one workspace (never global). Entries that fail verification are ignored and reported as a tamper event.

## D-024 · 2026-12-20 · Accepted — Windows created on demand
Keeping a hidden WebView2 window alive cost ~300 MB in 6 processes. The tray now creates its main window when opened and destroys it on close (idle tray: 14.5 MB, no WebView2). The window loads recent events from the store on open.

## D-025 · 2026-12-20 · Proposed — Gateway pause in M4
Network-layer flags stay Watch-only in M3. Pausing an HTTP request needs the proxy to hold the request before forwarding it; proposed for M4 with the MCP proxy, which needs the same mechanism.

## D-009 · 2026-12-20 · Proposed — Dashboard: Next.js + PostgreSQL + pg-boss
One datastore for SaaS and self-host (no Redis). Reconfirmed at M6.

## D-026 · 2026-12-20 · Accepted — Only the tray may answer a pause
The admin API checks the peer process of `/v1/decide` and accepts only the tray executable installed next to `agentvd`; any other same-user process gets 403. Identity is by path until signed binaries (M7). Clients also check the pipe's server runs as their own user before sending the token.

## D-027 · 2026-12-20 · Accepted — Stray input can only stop
The Pause dialog takes focus while the user may be typing elsewhere. Bare keys can only Stop; Allow needs Alt+A / Alt+W or a click, and each new prompt ignores input for its first second. Failing safe beats one-key convenience.

## D-028 · 2026-12-20 · Accepted — Holds never outlive their decider
When the last UI disconnects or the daemon stops, held actions go straight back to the agent's own permission prompt (`ask`) instead of waiting out the timeout. At most 64 holds at once; beyond that, `ask`.

## D-029 · 2026-12-20 · Accepted — Retention by chain prefix with an anchor
Old events are pruned as a contiguous prefix of the hash chain (by sequence, not timestamp) and the hash the first remaining row links to is stored as `chain_anchor`; `verify` starts from it. Default 90 days, 1–3650 configurable.

## D-030 · 2026-12-20 · Accepted — Content is judged, never kept
Tool results, web pages, file contents and MCP results are scanned for prompt injection in memory, after they have been passed on (the agent never waits for the scan), and are not stored; only the score and the matched signals are. Rules that need content run in a separate `phase: post`. A likely injection taints the session and its workspace for 30 minutes, so a sensitive action in another layer's session (hooks vs MCP proxy) is still connected to it.

## D-031 · 2026-12-20 · Proposed — Package checks ask public registries, on by default
To tell whether a package exists, how old and popular it is and whether it is known-malicious, AgentV Shield asks the package's own registry (the one the agent is about to download from) and OSV.dev. Only the package name and the pinned version are sent, with a User-Agent naming the product only; answers are cached. This sends data off the machine, which principle 5 limits, so it is a setting (Settings → Package checks, `supply_chain_lookups` in config.yaml). Default on, pending your decision; off leaves the offline checks (look-alike names, URL/git installs). In Watch mode lookups never delay the agent: findings arrive as a linked follow-up event. In Enforce mode (only if a `supply.*` pause rule is enforced) a synchronous install waits at most 2.5 s.

## D-032 · 2026-12-20 · Accepted — MCP proxy: decide calls, scan results after
The proxy decides `tools/call` before the server sees it; everything else is relayed untouched, so both the 2025-11-25 and 2026-07-28 protocol revisions work. Results are passed on first and scanned afterwards. When an Enforce rule fires and no one can be asked (tray not running), the call is answered with an `isError` result explaining why (fail closed for that call only); if the daemon cannot be reached, calls pass (fail open, counted). `mcp install` rewrites config files in place with a timestamped backup and keeps the original entry inside the wrapped one for an exact `mcp uninstall`.

## D-033 · 2026-12-20 · Accepted — `agentv run` observes, it does not contain
Descendants are found by sampling the process table every 25 ms rather than by placing the agent in a Job Object / process group as PLAN first said: containment would kill an agent's background processes when the agent exits and is not needed to observe. Successful exits are implied; non-zero exits are recorded. A command the agent's own hooks reported in the last 20 s is recorded but not judged again.

## D-034 · 2026-12-20 · Accepted — One finding, one report across layers
When two capture layers report the same rule on the same target in the same workspace within 20 s (e.g. Claude Code's hooks and the MCP proxy both see an MCP result), the second is recorded with `also_reported_by` and raises no new warning. Repeats from the same layer still count: the agent really did it twice.

## D-035 · 2026-12-20 · Accepted — File-edit content is not stored
Since M1, Write/Edit events stored the written text (truncated to 2 KB, redacted, encrypted). Rules still see the content, but storage now keeps only its size and the number of lines removed and added, matching the privacy statement.

## D-036 · 2026-12-20 · Accepted — Precompile rule regexes
Rule programs are built with `cel.OptOptimize`, so constant `matches()` patterns compile once at load instead of on every evaluation (rule evaluation 525 → 241 µs per command with 36 rules).

## D-037 · 2026-12-20 · Accepted — IDE extensions read through a bridge, never with the token
The VS Code extension starts `agentv ide-bridge` and talks JSON lines over its stdin/stdout. The bridge (Go) opens the admin pipe with the existing same-user server check and only forwards `GET` on status, events, sessions, pending and rules; it subscribes to the stream as a viewer. The extension never sees the admin token, so the many other extensions sharing its process cannot read the token through it, and a bug in the extension cannot change settings or answer a pause. Cost: one ~10 MB process per VS Code window. A same-user process can still run `agentv ui-info` (unchanged same-user limit).

## D-038 · 2026-12-20 · Accepted — LLM calls carry their session and workspace
Gateway LLM calls are linked to the agent session that made them: Claude Code's `metadata.user_id` (old `…_session_<uuid>` and new JSON `{"session_id": …}` forms), and for `agentv run` the run's session id carried in the proxy URL's password slot (it labels traffic and is not a secret, like the agent name in the username, D-020). The pipeline remembers each session's workspace for 12 hours and fills it into the session's events that have none, so a per-folder view includes model spend.

## D-039 · 2026-12-20 · Accepted — The extension never runs anything the workspace chooses
`agentv.path` is a machine-scoped setting (workspace settings cannot set it); without it the program is looked up by absolute path only (install folder, then absolute `PATH` entries), because on Windows a bare name can resolve from the current folder first. The bridge runs in the home folder. Event content is rendered with targets inside code blocks only, so URLs from agent activity are never clickable links.

## D-040 · 2026-12-21 · Accepted — Dashboard: plain `pg` + SQL migrations, own job queue
PLAN named Drizzle and pg-boss. pg-boss 12 needs Node 22 and the toolchain at the time (and the pinned CI) was on Node 20, so the dashboard has a ~100-line job table worked with `FOR UPDATE SKIP LOCKED`, retries with backoff (30 s doubling to 1 h) and a dedupe key. Queries are plain parameterised SQL through `pg`, with numbered `.sql` migrations applied under an advisory lock at start-up, so several replicas can start together. Still one datastore (Postgres) for SaaS and self-host, no Redis. Revisit pg-boss when Node 24 is adopted.

## D-041 · 2026-12-21 · Accepted — Organisation policy is signed, pinned and never rolls back
Each organisation has an Ed25519 signing key, stored sealed with the server key (AES-GCM, bound to the org id). A published policy is the JSON payload `{org_id, version, issued_at, rules, trusted_domains, upload_content}` plus its signature. A device pins the public key it received at enrolment and accepts a policy only if it verifies with that key, names its own organisation and has a higher version than the last one applied; the stored copy is re-verified on every start, so editing `org-policy.json` disables it rather than changing it. A compromised dashboard can still sign a looser policy: the key is the trust root, and rotating it needs re-enrolment (M7).

## D-042 · 2026-12-21 · Accepted — Organisation rule modes override and lock local ones
A rule the organisation sets (watch, enforce or off) replaces the device's own setting and cannot be changed locally (`rules mode` and the tray refuse it, showing "(org)"); rules left at "Device decides" stay local. Organisation trusted domains are added to the device's own. Leaving the organisation (`team leave`) removes the policy, and the running daemon drops it at once. A revoked device keeps its last policy until it leaves, so revocation never loosens protection.

## D-043 · 2026-12-21 · Accepted — What a device uploads
By default: event id, time, agent, action, layer, rule ids, severity, decision, model, tokens, cost, session id, the target with secrets already removed (home folder shown as `~`, at most 1 KB) and the workspace's folder name only (`repo`). Details (arguments, sizes, request metadata, still redacted) only when the organisation's signed policy turns on `upload_content`; the dashboard also drops details unless the org's current policy allows them. Prompt text, file contents and request bodies are never uploaded. Uploads go in batches of 500, resume from a cursor, and back off up to 15 minutes when the dashboard is unreachable.

## D-044 · 2026-12-21 · Accepted — Device credentials
Joining creates a random 32-byte device secret on the device, stored in the OS keychain (file fallback as for other secrets); the dashboard stores only its SHA-256. Enrolment tokens are single- or multi-use, expire (1–90 days), are shown once and stored hashed. A revoked device gets 401, stops syncing and is told why in `team status`. Dashboard URLs must be https (http only on loopback), without credentials in the URL, and the client ignores proxy environment variables so the agent's gateway settings cannot redirect it.

## D-045 · 2026-12-21 · Accepted — First account through a one-time setup token
When the dashboard has no users it prints a one-time setup token in its log (or uses `DASHBOARD_SETUP_TOKEN`); `/setup` needs it, so a freshly exposed instance cannot be claimed by whoever reaches it first. After that, accounts come only from invitations. Passwords use scrypt; sessions are random cookies stored hashed (HttpOnly, SameSite=Lax, Secure on https); 8 failed logins lock an account for 15 minutes; logins, enrolment and uploads are rate-limited per client.

## D-046 · 2026-12-21 · Accepted — Alert channels cannot reach internal addresses
Webhook, Teams, Splunk and Datadog destinations must be https and are resolved at connect time; private, loopback, link-local and metadata addresses are refused (DNS rebinding included), redirects are not followed, and replies are capped. `ALLOW_PRIVATE_WEBHOOKS=1` and `ALLOW_HTTP_WEBHOOKS=1` allow an internal SIEM for self-hosted installs. Slack URLs must be Slack incoming webhooks. Channel URLs, tokens and signing secrets are sealed at rest; webhooks can be signed with HMAC-SHA256 (`X-AgentVShield-Signature`). Event text is escaped for Slack and CSV cells that start with `= + - @` are neutralised.

## D-047 · 2026-12-21 · Proposed — Billing (Stripe) not built
The brief asks for Stripe billing; it is a paid external service, which needs your approval first. The dashboard has no plan limits or billing code yet; self-hosted builds will not need it.

## D-048 · 2026-12-21 · Accepted — Process watch for agents started normally
Agents started outside `agentv run` are found by sampling the process table without privileges (`adapters/agentwatch`): known agent executables (Claude Code, Codex CLI, Gemini CLI, Aider, ...) and interpreters (`node`, `python`, `bun` ...) whose command line names an agent package. Each agent becomes a session and every descendant process an `exec` event marked `capture_confidence: sampled`. Sampling misses processes shorter than the interval (about 50 ms); the privileged sensor (D-055) closes that gap. Chosen over requiring every user to launch agents through a wrapper.

## D-049 · 2026-12-21 · Accepted — File watch with inferred attribution
`adapters/fswatch` watches a short list of sensitive places (credential folders, shell start-up files, AgentV Shield's own data) with unprivileged OS notifications. Notifications say what changed but not which process, so a change made while an agent runs is attributed to that agent (the most recent if several) and marked `inferred`; changes with no agent running are the user's and are not recorded. Reads are not visible this way; hooks, the command parser and the sensor cover them.

## D-050 · 2026-12-21 · Accepted — `eval` and nested shells are unwrapped before rules run
The command parser unwraps `eval "..."`, `sudo`, `env`, `nohup` and nested `bash -c` / `sh -c` / `powershell -Command` strings, so `eval "curl x | sh"` is evaluated as the inner pipeline. Bounded depth prevents pathological nesting.

## D-051 · 2026-12-21 · Accepted — Release signing format
Every release file is listed in `SHA256SUMS`; `SHA256SUMS` and the channel manifest (`stable.json` / `beta.json`) are signed with an Ed25519 release key as `agentv-sig v1 <key id> <base64 signature>`, key id = first 8 bytes of SHA-256 of the public key. The public key and channel are compiled into the binaries (ldflags). Chosen over GPG (heavy tooling, key-server trust) and minisign/cosign (extra dependency for users); the format is small enough to verify with OpenSSL 3. OS code signing (Authenticode, Apple Developer ID) is applied on top when certificates exist.

## D-052 · 2026-12-21 · Accepted — Self-update flow
`agentv update` fetches the signed manifest (https only; plain http only to loopback for tests), verifies the signature with the compiled-in key, refuses downgrades, downloads the archive, checks its SHA-256 from the signed manifest, stops the daemon through `POST /v1/shutdown`, swaps binaries keeping `<name>.old`, restarts it and records the update as an event. `update --rollback` restores the previous binaries. The local admin API's shutdown endpoint exists for this and for `uninstall`; it needs the admin token like every admin call.

## D-053 · 2026-12-21 · Accepted — Installers and package channels
One set of templates (`deploy/packaging/`) feeds the release builder: `install.ps1` (user-level, no admin, optional PATH change), `install.sh` (verifies the signature when OpenSSL 3 is present, else the checksum), Homebrew formula, winget manifests, nfpm `.deb`/`.rpm`, a WiX `.msi` for MDM, and an npm wrapper with per-platform packages (no install scripts). All point at the same signed archives. Chosen so every channel installs byte-identical, verifiable binaries.

## D-054 · 2026-12-21 · Accepted — Uninstall scope
`agentv uninstall` reverses everything setup did: Claude Code hooks and gateway environment, MCP wrappers (restoring the original commands), the local CA from the user trust store, the login service, then stops the daemon. `--purge` also deletes the data folder; keystore secrets are deleted only for the default data folder (they are global, not per folder). `--dry-run` lists the steps. `--project` limits it to one repository's settings.

## D-055 · 2026-12-21 · Accepted — Optional privileged sensor as a separate binary
OS-level capture needs admin/root on every OS, so it lives in `agentv-sensor`, not in the daemon: the daemon keeps running as the normal user (least privilege) and the sensor only forwards events through the local ingest endpoint. On Windows it uses ETW (Kernel-Process for starts/stops, Kernel-File for opens), keeps only events from processes in an agent's tree, and only sensitive paths. macOS (Endpoint Security) and Linux (fanotify/eBPF) are not built yet.

## D-056 · 2026-12-21 · Accepted — Custom rules from the data folder
Users and organisations can add rules as `<data dir>/rules/*.yaml`, loaded with the default pack (duplicate ids are errors). A broken custom file is logged and skipped; the daemon keeps running with the rest. `agentv rules test --dir` checks them with their fixtures; `doctor` reports problems. Because an agent could drop a rule file there, writes to the data folder are covered by `self.tamper`, and the pack's rules cannot be replaced (only org policy can change their modes).

## D-057 · 2026-12-21 · Accepted — Docs site and landing page as static HTML
`tools/site` renders `docs/site/*.md` with goldmark into static pages with a strict CSP (no inline scripts, no third-party assets), so the site can be hosted on GitHub Pages or any static host. The "Book a demo" form is present but disabled: it collects personal data, so it waits for an approved endpoint and privacy notice.

## D-058 · 2026-12-21 · Accepted — Client address for rate limits
The dashboard trusts no client-supplied address header unless `TRUST_PROXY=N` is set; then it uses only the `X-Forwarded-For` entry appended by the Nth trusted proxy. Without a proxy all clients share one bucket (per-account limits and lockout still apply). Fixes the bypass found in the launch review.

## D-059 · 2026-12-21 · Accepted — Third-party notices generated at release
`tools/notices` collects licence and NOTICE texts from the Go module cache (`go list -deps` per target), npm production dependencies and Cargo metadata, and fails on GPL/AGPL dependencies (`-deny-gpl`). Release archives and npm platform packages ship `THIRD_PARTY_NOTICES.txt`; CI uploads the dashboard and tray notices for review.

## D-060 · 2026-12-21 · Accepted — Two-step sign-in with authenticator apps
TOTP (RFC 6238, SHA-1, 6 digits, 30 s, ±1 step) because every authenticator app supports it and it needs no extra service; WebAuthn/passkeys and SSO come later. The secret is sealed with the server key and bound to the user id; each step is accepted once (stored last step, conditional update against races); ten recovery codes are stored hashed and spent on use. After a correct password the user gets a 5-minute ticket (stored hashed, 5 tries) for the second step, so the password never travels twice. No QR code yet (it would need a new dependency): the key and an `otpauth://` link are shown. Organisation-wide "require two-step sign-in" is a follow-up.

## D-061 · 2026-12-21 · Accepted — Personal data export and deletion in the dashboard
Users can download their account data (JSON) and delete their account; the only owner of an organisation with other members must hand over ownership first, and organisations where they are the only member go with them. Their email is replaced by "[deleted user]" in audit entries. Owners can delete the organisation (everything cascades; members with no other organisation lose their accounts). Admins can delete a device with all its events, for a developer's erasure request. Deletions need the password, the second factor when on, and a typed confirmation. Event data belongs to the organisation (controller); the dashboard operator is the processor.

## D-062 · 2026-12-21 · Accepted — Product name AgentV Shield
The product is **AgentV Shield**; commands `agentv`, `agentvd` and `agentv-sensor`; Go module `github.com/agentv-dev/agentv-shield`; data folder and keystore entries use the new name; environment variables are `AGENTV_*`. No migration from the old names: nothing was released under them. Lower-case process names stay accepted for the tray check on every OS.

## D-063 · 2026-12-21 · Superseded — Earlier business model
Superseded by D-064 before any release; the details are kept in the maintainers' notes.

## D-064 · 2026-12-21 · Accepted — Free and open source under Apache-2.0 (supersedes D-063)
Everything is free and in one public repository under Apache-2.0: the daemon, CLI, rules, gateway, MCP proxy, sensor, tray app, VS Code extension and the self-hosted dashboard. No paid tier, no licence keys, no telemetry. Income comes from sponsorships (GitHub Sponsors and similar) and paid services for companies (support, rollout, custom rules, security reviews, training). Contributions use the DCO sign-off, no CLA. Copyright holder: "The AgentV Shield Authors". `LICENSE` and `NOTICE` ship in every archive and package. The site drops the "Book a demo" form (it would collect personal data and isn't needed) in favour of a support page and a contact email. Releases publish to the same public repository; `RELEASES_REPO` stays available but unused.

## D-065 · 2026-12-23 · Accepted — Agents may not change AgentV Shield's own protection
Only the tray app can answer a Pause (S6), but any process with the admin token could still weaken the rules. Requests that change protection now identify the caller by its process ID and walk up its parents: if an AI agent is found, or the chain is too deep to follow, the request is refused. The check covers every change, including ones that strengthen protection, so the rule is simple to explain. Restricting changes to the tray app was rejected: it would break the CLI for people without a desktop. Limits are listed in the threat model (S7).

## D-066 · 2026-12-23 · Accepted — The newest beta is "latest" until there is a stable release
Install commands and `agentv update` use GitHub's `releases/latest/download`, which ignores pre-releases, so with only pre-releases published both failed. Until the first stable version, betas are published as normal releases with "beta" in the name. After that they are marked as pre-releases again, and the beta channel will need its own fixed address before the first stable release ships.

## D-067 · 2026-12-23 · Accepted — Releases must contain the tray app
The tray app was built and tested in CI but never packed, so installed copies could not show or answer a Pause. Each platform now builds it natively and passes it to the release tool (`-tray os-arch=path`); CI fails if the Linux dry run lacks it. It is optional to the updater, because macOS and ARM have no build yet. After an update the running tray app is restarted: `agentvd` accepts decisions only from the installed program, not from its renamed old copy.

## D-068 · 2026-12-23 · Accepted — Recover rather than refuse to start
A damaged history or settings file used to stop the daemon from starting, and on Windows nothing restarted it after a crash. Being unprotected is worse than losing history, so damaged files are set aside (never deleted, except by retention or at the user's request), the last working settings are restored, and the tray app restarts the service (5 times in 10 minutes at most). Every recovery is shown to the user. Consequence: someone who can already write to the data folder can make the daemon start with an empty history; this is visible in the window and leaves the old file behind.

## D-069 · 2026-12-24 · Accepted — macOS: one app bundle, signed locally
All three programs live in `~/Applications/AgentV Shield.app/Contents/MacOS`, and `~/.local/bin/agentv` links to the command. That keeps the "same folder as `agentvd`" check for the tray app, and macOS needs a bundle to show notifications. There is no paid Apple certificate, so the installer signs the app ad hoc. Files fetched by the install command carry no quarantine mark, so Gatekeeper does not stop them; browser downloads are stopped until the user allows them. The caller of the admin API is identified with `LOCAL_PEERPID` and the program path the kernel reports.

## D-070 · 2026-12-24 · Accepted — The macOS window is built only when a runner exists
GitHub never assigned this repository a macOS machine (standard, Intel and newest images were tried), and a release must not wait for one. The macOS build runs only if the repository variable `MACOS_RUNNER` names a runner. `scripts/build-macos.sh` builds the same bundle on any Mac.

## D-071 · 2026-12-24 · Accepted — WebSockets pass through the gateway unread
Reading them would need a parser per provider. The connection is recorded with its size and the note that the content was not inspected. The exception is OpenAI's Responses endpoint: it is answered with 426, on which clients use HTTPS, where tokens, cost and secrets are visible.
