# Quick start

Five minutes from install to your first flag. Nothing is blocked: AgentV Shield starts in **Watch** mode, where it only records and warns.

## 1. Install

| System | Command |
|---|---|
| Windows | `irm https://github.com/agentv-dev/agentv-shield/releases/latest/download/install.ps1 \| iex` |
| macOS / Linux | `curl -fsSL https://github.com/agentv-dev/agentv-shield/releases/latest/download/install.sh \| sh` |
| Debian / Ubuntu, Fedora | the `.deb` / `.rpm` from the [release page](https://github.com/agentv-dev/agentv-shield/releases) |

The installers need no administrator rights. They check every download against the release's signed checksums, put `agentvd` (the background service), `agentv` (the command line) and the tray app in your user folder, and start them now and at login.

The window (tray app) is included for Windows x64 and for Linux x64 and ARM64 (Linux needs WebKitGTK 4.1). Windows on ARM has the command line and the background service. On macOS the release may not include the window yet; `sh scripts/build-macos.sh` builds and installs it on your own Mac.

AgentV Shield is a free project, and code-signing certificates cost money every year, so the programs are not signed yet. Windows or macOS may therefore show an "unknown publisher" or "unidentified developer" message. The installer checks each download against the checksums published with the release. If your system still stops it:

* **Windows:** choose **More info**, then **Run anyway**.
* **macOS:** use the install command above rather than a browser download. For a file from the browser, open **System Settings → Privacy & Security** and choose **Open Anyway**.

Prefer to build it yourself? On a Mac, run `sh scripts/build-macos.sh` in a copy of the repository. If you would like to help pay for certificates, see [Support](support.md). Thank you!

> winget, Homebrew and npm packages are not published yet.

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

* `agentv open` opens the window: live feed, sessions, rules and settings. Paused actions appear in a dialog on their own.
* The VS Code extension shows status and the current session's timeline in your editor.
* Turn a rule from Watch to Enforce, so it pauses the action for your decision: `agentv rules mode rce.download_and_execute enforce`.
* Connect to your team's dashboard: `agentv team join https://shield.example.com --token …`.

## Removing it

```
agentv uninstall --dry-run   # see what would be removed
agentv uninstall             # remove hooks, MCP wrappers, the CA, login start-up and the programs
agentv uninstall --purge     # … and delete recorded events and keys
```
