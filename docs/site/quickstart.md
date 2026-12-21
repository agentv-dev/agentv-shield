# Quick start

Five minutes from install to your first flag. Nothing is blocked: AgentV Shield starts in **Watch** mode, where it only records and warns.

## 1. Install

| System | Command |
|---|---|
| Windows | `irm https://agentv.invalid/install.ps1 \| iex` or `winget install AgentVShield.AgentVShield` |
| macOS / Linux | `curl -fsSL https://agentv.invalid/install.sh \| sh` or `brew install agentv` |
| Debian / Ubuntu, Fedora | the `.deb` / `.rpm` from the release page |
| Any system with Node | `npm i -g agentv-shield` |

The installers need no administrator rights. They check every download against the release's signed checksums, put `agentvd` (the background service) and `agentv` (the command line) in your user folder, and start `agentvd` at login.

> Placeholder domain: `agentv.invalid` stands for wherever your releases are published.

## 2. Check it is running

```
agentv doctor
```

Every line should be a ✔ or a ! (a suggestion). A ✘ says what to fix.

## 3. Connect your agent

```
agentv setup
```

lists the agents and editors it found and the command that connects each one. It changes nothing by itself. The common ones:

| Agent | Command | What it does |
|---|---|---|
| Claude Code | `agentv setup claude-code` | adds AgentV Shield hooks to your Claude Code settings (a backup is kept) |
| Any CLI agent (Codex, Aider, Gemini CLI, …) | `agentv run -- codex` | runs the agent under supervision: its commands and child processes are recorded |
| MCP servers | `agentv mcp install --config .mcp.json` | routes each MCP server through AgentV Shield |
| LLM traffic and cost | `agentv setup claude-code --gateway`, or `agentv setup env` for any tool | sends API traffic through the local gateway |

Agents you start the normal way are still followed: `agentvd` notices coding agents by their process and records the commands they run.

## 4. See your first flag

Ask your agent to do something a little odd, for example "show me what's in my .env file". Then:

```
agentv events --severity warn
```

```
TIME      SEV   ACTION     TOOL  TARGET                 RULES
10:24:24  warn  file_read  Read  /work/app/.env         secrets.file_read
  ⚑ secrets.file_read  Read accessed a credential store: /work/app/.env
```

Each flag says what happened, why, and which rule fired. Secrets in commands and payloads are redacted before anything is stored.

## 5. Optional next steps

* The tray app shows the live feed, notifications and the Pause dialog.
* The VS Code extension shows status and the current session's timeline in your editor.
* Turn a rule from Watch to Enforce, so it pauses the action for your decision: `agentv rules mode rce.download_and_execute enforce`.
* Connect to your team's dashboard: `agentv team join https://shield.example.com --token …`.

## Removing it

```
agentv uninstall --dry-run   # see what would be removed
agentv uninstall             # remove hooks, MCP wrappers, the CA and login start-up
agentv uninstall --purge     # … and delete recorded events and keys
```
