# Privacy and data handling

AgentV Shield is local-first: what it records stays on your computer unless you, or your organisation, connect it to a team dashboard. **One feature contacts the internet by default:** when an agent installs a package, its name is looked up in the public registry to catch fake or malicious packages. You can turn that off (below).

## What is recorded on your computer

* **Metadata about each action**: time, agent, session, workspace, the command line, file path or destination host, severity, rules and decision.
* **Token counts and cost** of LLM calls seen by the gateway.
* **Not stored:** prompt text (only its length), the text written in file edits (only sizes and line counts), the content of fetched pages, files and MCP results (scanned in memory for prompt injection, then discarded).

Secrets are replaced by a fingerprint (`«redacted:github-token:9f2c…»`) **before** an event is stored. Event details are encrypted with AES-GCM using a key held in your operating system's keystore (Windows Credential Manager, macOS Keychain, Secret Service), and rows are hash-chained so tampering is detected. Events are deleted after 90 days (`retention_days`).

If the history file is ever damaged, it is set aside as `events.db.damaged-…` and a new one is started. The same 90 days apply to the set-aside file.

## Seeing, saving and deleting your data

* **See it:** everything recorded is in the window's Activity page.
* **Save it:** `agentv export FILE` writes all of it to a file, one action per line.
* **Delete it:** Settings → Delete all activity removes every recorded action, including set-aside files. Other copies, such as your backups, exported files or a team dashboard, are not affected.
* **Remove everything:** `agentv uninstall --purge` also deletes settings and keys.

## What leaves your computer

| When | What | To |
|---|---|---|
| Package checks (on by default, can be turned off) | the package name, and its version if one is given. Never your code, commands or identity. Names of private packages are included, so turn this off if those are confidential | the package's public registry (npm, PyPI, crates.io, …) and OSV.dev |
| You run `agentv update` | a request for the signed release manifest | the release server |
| You join a team dashboard | event **metadata** (redacted), device name, AgentV Shield version | your organisation's dashboard |
| Your organisation opts in to content | redacted content snippets | your organisation's dashboard |

Package checks can be turned off in the tray's Settings or with `supply_chain_lookups: false` in `config.yaml`. Typosquatting checks still run offline.

## The local network gateway

The gateway runs only on `127.0.0.1`. TLS inspection needs a local certificate authority that **you** install. It is created on your computer and never leaves it. Its key is encrypted with a keystore-held key, and the certificate is restricted (with critical name constraints) to the LLM provider domains, so it cannot be used to impersonate your bank or email. See the TLS FAQ.

## Local access

The admin API used by the tray app and the VS Code extension listens only on a named pipe (Windows) or Unix socket (macOS, Linux) that only your user can open, and it needs a token kept in your keystore. The hook endpoint listens on `127.0.0.1` only and rejects requests from web browsers.

## Crash reports and telemetry

There are none. AgentV Shield sends no usage statistics.
