# AgentV Shield for VS Code

See what AI coding agents do in your workspace (Claude Code, Copilot agent mode, Cursor, Codex CLI, Aider, Cline and others) without leaving the editor.

AgentV Shield runs as a small background program on your machine. It watches the commands agents run, the files they read and write, the network calls and MCP tools they use, and flags the risky ones. This extension shows that activity for the folders you have open.

## What you get

- **Status bar:** `Watching`, or `Enforcing` if you enforce any rules, plus the number of flagged actions and the agents' model spend in this workspace over the last 24 hours. It turns red while an action is paused and waiting for your decision.
- **Agent sessions view:** every agent session that worked in this workspace, newest first. Expand one for a step-by-step timeline. Flagged steps are marked, and the filter button hides everything else. Each session shows its token use and cost when the agent's model traffic goes through AgentV Shield.
- **Notifications:** a non-modal notice when an agent does something flagged in this workspace. They are limited to one per rule per minute and three a minute in total.
- **Problems panel:** flagged agent reads or edits of workspace files (for example a CI workflow) appear as warnings on that file.
- **Details:** select a step to see why it was flagged, which rule fired, what happened, and which secrets were removed before storage.

## What it does not do

- It never blocks anything and never answers a paused action. Decisions are made only in the AgentV Shield app, so no extension, or an agent typing into the editor, can approve a paused action.
- It sends nothing anywhere. It talks only to the AgentV Shield program on this machine, through `agentv ide-bridge`, which allows read-only requests. The extension never holds AgentV Shield's admin token.
- It never runs anything from your workspace. The `agentv.path` setting can only be set per machine, so a repository's own settings cannot point it at another program.

## Requirements

AgentV Shield must be installed and running (`agentv daemon`, or the AgentV Shield app). Agents are watched once they are set up:

- Claude Code: `agentv setup claude-code`
- Any CLI agent: `agentv run -- <agent command>`
- MCP servers: `agentv mcp install --config <file>`

## Settings

| Setting | Default | |
|---|---|---|
| `agentv.path` | empty (search the install folder and `PATH`) | Full path to the `agentv` program (machine only) |
| `agentv.notifications` | `all` | `all`, `pauses` (paused actions only) or `off` |
| `agentv.problems` | `true` | List flagged reads and edits of workspace files in Problems |
| `agentv.historyDays` | `7` | Days of sessions shown in the sidebar (1–90) |

## Remote workspaces

The extension runs where your workspace files are (VS Code's default). With Remote SSH, WSL or containers, install AgentV Shield on that machine too; that is where agents run.
