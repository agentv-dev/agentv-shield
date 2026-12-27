# AgentV Shield — Threat Model (STRIDE)

Status: v0.1 (Phase 0) · Last updated: 2026-12-20 · Review at the end of every milestone.

## 1. Scope & assets

**What we protect**
- A1 Developer secrets that pass through AgentV Shield (keys, tokens, `.env` contents, prompts, code).
- A2 The integrity of the event log (audit value depends on it).
- A3 The integrity of policy and decisions (an attacker must not turn "stop" into "allow").
- A4 The local CA private key (if stolen, attacker can MITM the user's TLS).
- A5 Device enrolment credentials and org policy-signing keys.
- A6 Team dashboard tenant data (multi-tenant isolation).
- A7 The update channel (a compromised update = RCE on every install).

**Adversaries**
- T1 A **misbehaving or prompt-injected AI agent** running as the same OS user (primary).
- T2 Malicious content the agent ingests (web pages, packages, MCP servers, issue text).
- T3 Other local processes / other local users on a shared machine.
- T4 Network attacker (between device and dashboard / registries / update server).
- T5 Malicious or compromised dashboard tenant / insider.
- T6 Supply-chain attacker targeting AgentV Shield's own dependencies or build.

**Key assumption, stated plainly:** a process running as the same user with no OS privilege separation can, in principle, do anything that user can — including stopping AgentV Shield. Without the optional privileged sensor or enterprise managed settings, AgentV Shield **detects and records** tampering; it cannot guarantee prevention against T1.

## 2. Trust boundaries & data flows

```
agent ──(B1 hook POST, loopback)──▶ agentvd ◀──(B2 pipe/UDS)── CLI / tray / VS Code
agent ──(B3 HTTPS via local CA)──▶ gateway ──▶ internet / LLM providers
MCP client ──(B4 stdio)──▶ mcp wrap ──▶ MCP server process
sensor (privileged) ──(B5 pipe/UDS)──▶ agentvd
agentvd ──(B6 TLS, mTLS device cert)──▶ dashboard      dashboard ──(signed policy)──▶ agentvd
update server ──(B7 signed artefacts)──▶ updater
```

## 3. STRIDE analysis

### Spoofing
| # | Threat | Mitigation |
|---|---|---|
| S1 | Local process forges hook events / decisions on the loopback port (B1) | Bind 127.0.0.1 only; bearer token; token is **write-only scope** (cannot read events or change config); reject requests with a browser `Origin`/non-JSON content type (blocks DNS-rebinding / drive-by from a browser). |
| S2 | Process impersonates the tray/CLI on the admin API (B2) | Named pipe with user-SID DACL / Unix socket 0600 in a 0700 dir; separate admin token required on every request. **Implemented:** DACL/socket permissions + token; clients refuse a pipe served by another user (server SID check, Go CLI and tray); `/v1/decide` only from the tray executable next to `agentvd` (peer PID → image path; Windows, Linux and macOS). settings, rule modes, allowlist and shutdown refuse callers started by an AI agent (S7). **Remaining:** read endpoints accept any same-user process holding the token; binary identity is by path, not signature, until M7. |
| S3 | Fake sensor injects events | Sensor installed by admin, authenticates with its own key; events marked `layer=sensor` only if authenticated. |
| S4 | Rogue dashboard / MITM on enrolment (B6) | TLS with system roots + optional pinning; enrolment token single-use, short-lived; device keypair generated locally; org policy key pinned at enrolment. |
| S6 | Agent answers its own pause (same user reads the admin token via `agentv ui-info` or the config dir, then calls `/v1/decide`) | **Mitigated (Windows, Linux; macOS implemented, not yet run on a real Mac):** decisions are accepted only from the tray executable in `agentvd`'s folder; verified live (403 for another process). Every decision records the decider. **Residual:** a same-user agent could replace the tray binary in that folder or drive the tray's window (synthetic input); the dialog ignores input for 1 s per prompt and stray keys can only Stop. Closed fully by signed binaries in a protected install folder (M7). |
| S7 | Agent that cannot answer its pause weakens the protection instead: puts the rule back in Watch, sets the pause to time out to "allow", or stops the daemon through the admin API | **Mitigated (Windows, Linux; macOS implemented, not yet run on a real Mac):** rule-mode, settings, allowlist and shutdown requests are refused when the calling process (peer PID) is an AI agent or was started by one; accepted changes are recorded with the programs behind them, and a refused one raises a `self.tamper` warning that names the agent. On Windows a request whose chain of parents is cut (a parent has exited) is refused too. So are background jobs: the caller itself, a shell or a script directly below systemd, cron or Task Scheduler. On Linux an inherited `CLAUDECODE`, `GEMINI_CLI` or `AI_AGENT` variable also identifies the agent. **Residual:** an agent that detaches a program of its own which then makes the request through a child, or gives itself a terminal, and clears those variables; it runs as the same user, an agent running inside an editor (Copilot, Cursor: indistinguishable from the user's own terminal there), an agent AgentV Shield does not know by name and that was not started with `agentv run`, and editing `config.yaml` then restarting the daemon (flagged by `self.tamper`, limitation 1). macOS: caller not checked yet. |
| S5 | Agent spoofs its identity (claims to be a different agent) | Identity is "best evidence" and labelled with `detected_by`; never used as an authorization input for allowing actions. |

### Tampering
| # | Threat | Mitigation |
|---|---|---|
| T1 | Agent edits `~/.claude/settings.json` to remove hooks or set `disableAllHooks` | Self-protection rule (pause in Enforce); `ConfigChange` hook event; file watcher on known agent config paths; missing-heartbeat events; enterprise: managed settings + `allowManagedHooksOnly`. |
| T2 | Agent edits AgentV Shield policy/config files | Config only changeable via admin API; files outside workspace, signature/HMAC over local policy; tamper → event + warn. |
| T3 | Agent deletes/edits the event DB | DB in app data dir; append-only hash chain over event rows (each row includes hash of previous); gaps/breaks reported by `doctor` and to the dashboard. |
| T4 | Malicious YAML rule pack | No code execution in rules (CEL sandbox, cost limits); org packs signed (Ed25519); YAML parsed with strict decoding, size and depth limits. |
| T5 | Tampered update | Signed manifests (Ed25519 key offline) + OS code signing; downgrade protection with rollback to last known-good only. |
| T7 | Agent edits `allowlist.json` to pre-approve its actions | Each entry HMAC-signed with a keystore secret; unsigned or altered entries ignored and logged as tamper. Same-user keystore access remains (limitation 1). |
| T6 | Proxy rewrites traffic | Gateway never modifies request/response bodies (except an explicit block response); integrity tests on fixtures. |

### Repudiation
| # | Threat | Mitigation |
|---|---|---|
| R1 | "The agent didn't do that" / "I didn't approve that" | Every decision stores rule ids, mode, decider (auto/user), latency; user decisions recorded with timestamp; hash-chained log; dashboard copies are immutable per tenant. |
| R2 | Gaps when the daemon is down | Heartbeat + startup event include last-seen sequence; downtime windows are explicit in reports. |

### Information disclosure
| # | Threat | Mitigation |
|---|---|---|
| I1 | Secrets persisted in DB/logs | Redaction **before** storage, logging, crash reports or upload; content columns AES-GCM encrypted with keystore key; slog redaction handler; tests assert no fixture secret reaches disk. |
| I2 | CA private key theft (A4) | Generated locally, never leaves device; key sealed with AES-256-GCM under a keystore-held secret, 0600 file; ECDSA P-256, 2-year validity, `agentv ca rotate`; leaf certs 7 days, memory only. **Critical name constraints** limit the CA to LLM provider domains (D-015), so a stolen key cannot impersonate other sites to clients that enforce constraints (Go, OpenSSL ≥1.0, Node, Windows CryptoAPI, macOS). Not trusted anywhere by default: per-agent `NODE_EXTRA_CA_CERTS` / CA bundle; OS store only via `ca install` with the OS consent prompt. |
| I8 | Gateway sees prompts and code in cleartext | Content is held in memory only for parsing and scanning (bounded); only metadata, token counts and redaction fingerprints are stored. Secrets in bodies are reported as detector names + fingerprints, never values. |
| I9 | Upstream request paths stored in events | Query strings dropped (only key names kept); paths can still contain identifiers (e.g. an organisation id in provider URLs). Accepted for local storage; to be minimised before dashboard upload (M6). |
| I3 | Agent reads AgentV Shield's DB to learn about the user | Encrypted content; self-protection rule flags reads of AgentV Shield paths. Honest limit: same-user process can call the keystore too. |
| I4 | Over-collection to dashboard | Metadata-only by default; content requires org opt-in **and** is redacted; per-field allowlist; user-visible "what is shared" screen. |
| I5 | Cross-tenant leak in SaaS | Tenant id on every row + Postgres row-level security; tests for isolation; per-tenant encryption keys for content. |
| I6 | Local API exposes events to other local users | Per-user daemon, per-user ACLs (S2). |
| I7 | Hook token visible to agent (it lives in agent settings/env) | Accepted: write-only scope limits impact to event forgery (S1); forged events are attributable to the hook layer. |

### Denial of service
| # | Threat | Mitigation |
|---|---|---|
| D1 | Agent (or attacker) floods events | Per-source rate limits; bounded queues; drop counters reported as events; batched writer. |
| D2 | Shield failure blocks the developer | Fail-open in Watch (`onFailure: continue`, short hook timeout); proxy tunnels on internal error; configurable fail-closed only for Enforce rules. |
| D3 | Pathological regex / CEL | RE2 semantics (Go `regexp`, linear time); CEL cost limits; payload size caps on scanning (scan first N KB + sampled tail, flag truncation). |
| D5 | Pause used to stall the developer, or a stuck UI holds the agent forever | Hold is bounded (5–600 s, default 60) with a configured timeout action; no UI connected → no hold (agent's own prompt); hook timeout set to pause + 15 s so the agent never times out first. |
| D4 | Huge/slow streaming responses | Tee-parse with bounded buffers; never hold upstream bytes. |

### Elevation of privilege
| # | Threat | Mitigation |
|---|---|---|
| E1 | Local API as RCE vector | No endpoint executes commands or loads code; config changes validated against schema; no shell-outs with user-controlled strings. |
| E2 | Privileged sensor abused | Minimal surface: emits events only, no inbound commands except health; authenticated; separately signed. |
| E3 | `mcp wrap` / `agentv run` launching attacker-chosen binaries | Only launches the command the user configured; shows the exact command at setup (per MCP security guidance); no PATH hijack (resolve absolute path at setup). |
| E4 | Installer / updater runs with admin rights | Per-user install by default; MSI/pkg only for enterprise; updater verifies signature before any elevation. |
| E6 | Agent-controlled strings (commands, paths, URLs) rendered in the tray webview | Rendered with `textContent` only (no HTML), strict CSP (`script-src 'self'`, no inline script), no remote content; the webview can call only fixed Rust commands, which forward allow-listed API paths and run the CLI with fixed arguments (no shell). |
| E5 | Dependency compromise (T6) | Pinned versions, `go.sum`/lockfiles, `govulncheck`/`osv-scanner` in CI, minimal deps, reproducible builds, SLSA provenance, SBOM. |

### M4 additions (2026-12-20)
| Threat | STRIDE | Mitigation | Residual |
|---|---|---|---|
| A local process posts fake events to `/v1/ingest` (run / MCP layers) | S, T | Same bearer token and loopback-only listener as the hook endpoint; layer must be `process`, `mcp` or `fs` | A same-user process that can read config.yaml can forge events, as with hooks (S1) |
| An agent or malicious MCP server edits the MCP config to drop the proxy | T | `self.tamper` flags `agentv mcp uninstall` and hand edits that remove the wrap; the original entry is kept for audit | Detection, not prevention (same-user limit) |
| A malicious MCP server floods or malforms the stream | D | Lines relayed as-is; only `tools/call` and its response are parsed; inspected content capped (1 MB hook text, 256 KB scan window, 32 MB HTTP body) | A huge single message is relayed and buffered once |
| The HTTP MCP proxy is used by a web page | S, E | Listens on loopback only; requests with a non-loopback `Origin` get 403 | Other local processes can use it, as they could the upstream directly |
| Package lookups reveal what the user installs | I | Only name and pinned version, sent to the package's own registry and OSV.dev; generic User-Agent; cached; can be turned off (D-031) | OSV.dev and the registries see the names (the registry sees them anyway on install) |
| A slow or hostile registry stalls the daemon | D | Lookups off the hook path, 15 s timeout, 4 at once, 48 MB response cap, failures cached 10 min | Enforce-mode installs wait up to 2.5 s |
| Attacker-planted text triggers false "injection" warnings (alert fatigue) | D | Warn only; quoted mentions weigh less; taint expires after 30 min | Some noise is possible on security write-ups |
| Content scanned for injection is kept on disk | I | Never stored (D-030); file-edit content no longer stored (D-035) | Commands, paths and URLs are stored, redacted and encrypted |

### M5 additions (2026-12-20)
| Threat | STRIDE | Mitigation | Residual |
|---|---|---|---|
| Another VS Code extension (same extension host) abuses AgentV Shield's extension to read the token or answer pauses | S, E | The extension holds no token; `ide-bridge` forwards read-only GETs only; pause decisions only from the tray binary (D-026, D-037) | Any same-user process can read events via `ui-info` (same-user limit) |
| A malicious repository makes the extension run its own `agentv.exe` | E | `agentv.path` machine-scoped; absolute-path lookup only; child runs in the home folder (D-039) | A user who sets `agentv.path` to a planted file |
| Agent activity contains a phishing/exfil URL that the details view turns into a link | S | Targets rendered only in code blocks; explanations stripped of targets; Markdown tooltips likewise (D-039) | Text copied by the user |
| A looping agent floods the editor with notifications | D | One per rule per minute, three per minute total, setting to limit to pauses or off | The Problems list keeps at most 5 entries per file |
| Event data exposed to the editor | I | Only redacted metadata the daemon already stores; content of file edits is not stored (D-035) | Commands, paths and URLs are visible to anyone at the screen |

### M6 additions (2026-12-21)
| Threat | STRIDE | Mitigation | Residual |
|---|---|---|---|
| A forged or edited policy loosens rules on devices | T, E | Ed25519 signature checked against the key pinned at enrolment; org id and higher version required; stored copy re-verified at start (D-041) | A compromised dashboard (or its server key) can sign policies; key rotation needs re-enrolment |
| An old policy is replayed to undo enforcement | T | Devices reject versions not higher than the last applied | Leaving and re-joining resets the version |
| A local agent switches off an enforced org rule | T, E | Org modes lock local changes (D-042) | A same-user process can run `team leave` or delete the files (same-user limit, recorded as tamper/meta events) |
| Someone claims a newly exposed dashboard | S, E | One-time setup token from the server log (D-045) | Anyone who can read the server log |
| Stolen device secret uploads fake events | S, T | Secret in the OS keychain, stored hashed on the server, revocable; events are attributed to the device | Fake events from a stolen secret until revoked |
| Enrolment token leaked | S | Expiring, limited uses, shown once, stored hashed, revocable | Use within its lifetime |
| Dashboard used to reach internal services (SSRF) through alert channels | E, I | https only, connect-time address check (incl. rebinding), no redirects, capped replies; opt-in for internal targets (D-046) | Admins with `ALLOW_PRIVATE_WEBHOOKS=1` |
| Sensitive content reaches the dashboard | I | Metadata only by default; targets already redacted, home folder hidden, workspace reduced to its name; details only with the org's signed opt-in, dropped server-side otherwise (D-043) | Commands, paths and URLs in targets |
| Cross-organisation data access | I, E | Every query is scoped by the viewer's org id; roles checked in each server action; composite primary keys `(org_id, id)` | No row-level security in Postgres yet |
| Web attacks on the dashboard (XSS, CSRF, clickjacking, CSV injection) | T, E | React escaping, strict CSP, `frame-ancestors 'none'`, SameSite cookies and Next.js server-action origin checks, CSV formula neutralising | Pen test not done |
| Brute force and floods | S, D | scrypt, lockout after 8 failures, per-client rate limits, body caps, 1,000 events per upload | Rate limits are per replica |
| Secrets in the dashboard database | I | Org signing keys and channel secrets sealed with `DASHBOARD_SECRET_KEY` (AES-GCM, bound to org); passwords scrypt; sessions, tokens and device secrets stored as hashes | Losing the server key makes sealed data unreadable; backups of DB + key together expose it |

### M7 additions (2026-12-21)
| Threat | STRIDE | Mitigation | Residual |
|---|---|---|---|
| A malicious update is installed (compromised server, MITM) | T, E | Manifest and checksums signed with the release key compiled into the binary; https only; downgrades refused; archive hash from the signed manifest (D-051, D-052) | Theft of the release private key; keep it offline or in a KMS |
| An agent stops the daemon through the admin API's shutdown endpoint | D, T | Admin token and per-user pipe/socket; the stop is recorded with its reason | Same-user processes can read the token (limitation 1) |
| An agent drops a custom rule that weakens detection | T, E | Custom rules can only add rules, not replace pack rules; data-folder writes fire `self.tamper`; `doctor` lists custom rules (D-056) | Same-user write access to the data folder |
| The elevated sensor is abused for privilege escalation | E | Separate binary, no listening port, only posts to the daemon's ingest endpoint; reads ETW, executes nothing; installed only by an admin | A bug in the ETW parser runs with admin rights; fuzzing planned |
| Fake events injected into the ingest endpoint | S, T | Loopback only, token-protected, browser requests refused | Same-user processes holding the token |
| Inferred attribution blames the wrong agent | R | Events carry `capture_confidence: inferred` / `sampled`; UI shows it | Mis-attribution when several agents run at once |
| Installer script tampered with in transit | T | Served over https; archives checked against signed checksums (signature with OpenSSL 3, checksum otherwise) | `curl \| sh` trusts the server for the script itself; package managers are the stronger path |
| Stolen dashboard password used to sign in | S | Optional two-step sign-in (TOTP, one-time codes, recovery codes), ticketed second step with 5 tries, invitation acceptance cannot skip it (D-060) | Not mandatory per organisation yet; TOTP can be phished in real time (WebAuthn later) |
| A session hijacker deletes the account or organisation | T, D | Password + second factor + typed confirmation for deletions (D-061) | None beyond a stolen password and code together |
| Dashboard rate limits bypassed by spoofed address headers | S, D | Fixed: no header trusted without `TRUST_PROXY` (D-058) | Shared bucket when run without a proxy |

## 4. Product-level threats (things AgentV Shield detects for the user)
Covered by the rule pack, not by this document: secrets access/egress, exfiltration, destructive commands, RCE patterns, supply chain, prod access, codebase integrity, prompt injection, self-protection.

## 5. Known limitations (documented to users)
1. Same-user tampering can be detected but not prevented without the privileged sensor or managed settings.
2. Claude Code docs state hooks are not an enforcement boundary.
3. Pinned TLS and QUIC traffic are metadata-only; traffic that bypasses the proxy settings is not seen at all until OS-level capture (M7).
4. Process-tree sampling in `agentv run` misses processes shorter than ~25 ms, and on macOS sees only the launched command, until the sensor (M7).
5. Gateway cost figures are list-price estimates from a dated table; subscription traffic (Copilot, Cursor, Claude plans) is shown as tokens without a dollar figure.
6. Prompt-injection detection is heuristic (phrases and hidden-text tricks); paraphrased or encoded instructions can pass. It flags, it does not sanitise content.
7. Supply-chain facts come from public registries and OSV; a package published minutes ago can be malicious before any advisory exists (the age and download rules are the defence there).
8. Shell rules read the command line, not what a program does. Commands put together at run time (`$a$b`, Base64 piped into a shell) and file access inside another language (`python3 -c "open(...)"`) can pass. Only the first 256 KB of a command are checked.

## 6. Open items
- ~~Verify Windows ETW privilege requirements~~ — confirmed at M7: starting a kernel trace session needs admin (access denied unelevated). macOS ES still to verify.
- ~~Decide CA name-constraint strategy at M2~~ — done (D-015).
- Gateway attribution is self-declared (proxy username, D-020): a process can mislabel its traffic. `agentv run` (M4) sets it for the tree it launches; process-based attribution for everything else needs OS capture (M7).
- The gateway listener accepts any local process (no token), like any local proxy. It only forwards; it exposes no data. Revisit if a forwarding abuse case appears.
- Pen-test plan before first public release.
