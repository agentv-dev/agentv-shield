# How detection works

AgentV Shield watches the three things every coding agent ends up doing, whichever vendor or model is behind it: **running commands**, **touching files** and **talking to the network**. Each part that captures activity (a *layer*) turns what it sees into the same event, and one rule engine judges every event the same way.

## Layers

| Layer | How it sees | Needs |
|---|---|---|
| Agent hooks | Claude Code calls AgentV Shield before and after every tool call (Bash, Read, Write, Edit, WebFetch, MCP tools). This layer gives the richest context and is the only one that can pause before an action. | `agentv setup claude-code` |
| Supervised run | `agentv run -- <agent>` records the agent's whole process tree: commands, arguments, working folder, exit codes. | nothing |
| Process watch | `agentvd` recognises coding agents started the normal way (claude, codex, gemini, aider, goose, opencode, and Node/Python-hosted agents) and records the commands they run. It samples every 50 ms, so a command that finishes faster can be missed. | nothing (on by default) |
| File watch | Changes to credential folders, shell start-up files, scheduled-start locations and AgentV Shield's own data are recorded while an agent is running. These are linked to the running agent by timing, and the event says so. | nothing |
| Network gateway | A local HTTP(S) proxy. It reads LLM calls (Anthropic, OpenAI, Azure OpenAI, Google, Bedrock, OpenRouter, Mistral, Groq, local Ollama/LM Studio) for model, tokens and cost, and scans every outbound request for secrets and unusual destinations. | `setup --gateway` or `setup env`; a local CA for TLS (see the TLS FAQ) |
| MCP proxy | Wraps MCP servers (stdio or HTTP), so every tool call and result is recorded and results are scanned for prompt injection. | `agentv mcp install` |
| Kernel sensor (Windows, optional) | `agentv-sensor` reads the kernel's event stream, so it sees every file an agent process opens, including reads, and processes too short for sampling. | an elevated prompt |

## The rule engine

Rules are YAML files with a [CEL](https://cel.dev) condition. They are compiled once at start-up and evaluated in-process; a typical decision takes well under a millisecond. The default pack covers:

* **Secrets access**: SSH keys, cloud credentials, `.env` files, private keys, browser profiles.
* **Secrets egress**: API keys, tokens and private keys in any outbound request, found by pattern detectors and an entropy check.
* **Exfiltration**: uploads to paste and file-sharing sites, newly seen domains, data piped into `curl`/`nc`, DNS-tunnelling heuristics.
* **Destructive commands**: `rm -rf` outside the workspace, force-pushes to protected branches, `terraform destroy`, dropping databases, and similar.
* **Remote code execution**: `curl | sh`, `iex (iwr …)`, running downloaded binaries.
* **Supply chain**: installs of packages that don't exist (hallucinated names), are days old, look like typosquats, have install scripts or known advisories.
* **Production access**: commands that use contexts, profiles or hosts matching your organisation's "prod" patterns.
* **Codebase integrity**: deleting or skipping tests, editing CI config, exposing secrets through `.gitignore`, disabling security checks.
* **Persistence**: changes to shell start-up files, SSH `authorized_keys`, login items and scheduled tasks.
* **Prompt injection**: instructions aimed at agents in fetched pages, files or MCP results, especially when a sensitive action follows in the same session.
* **Self-protection**: an agent trying to stop, reconfigure or read AgentV Shield.

Run `agentv rules list` for the full list on your machine.

## Severity and modes

| Severity | What you see |
|---|---|
| Log | Recorded silently. Most events. |
| Warn | A notification; the agent keeps going. |
| Pause | The action is held until you choose **Allow once**, **Always allow** (for that action or that rule in that workspace) or **Stop**. |

Every rule ships in **Watch** mode: a rule that would pause only warns, and the event is marked `*`. Switching a rule to **Enforce** (`agentv rules mode <id> enforce`, the tray's Rules view, or your organisation's policy) lets it pause. If nobody answers, the action is stopped after 60 seconds (configurable).

## What is stored

Each event has the same fields whichever layer produced it: time, agent, session, workspace, layer, action, target, redacted details, tokens and cost, severity, rules and decision. Secrets are replaced with a fingerprint (`«redacted:anthropic-api-key:a31c0fb6»`) before an event is written. Events are kept for 90 days in an encrypted local database whose rows are hash-chained, so editing or deleting them is detected (`agentv verify`).

## Limits worth knowing

* An agent running as your user can, in principle, stop AgentV Shield. It can't do so without being recorded: stopping or changing AgentV Shield is itself flagged.
* File changes found by the file watch are linked to an agent by timing, not proof. Only the kernel sensor and the agent hooks say exactly which process did it.
* Without the gateway's TLS inspection, traffic is seen as metadata only (destination, size, timing).
