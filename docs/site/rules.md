# Writing rules

Custom rules are YAML files in the `rules` folder inside AgentV Shield's data folder. That is `%LOCALAPPDATA%\AgentVShield\rules` on Windows, `~/Library/Application Support/AgentVShield/rules` on macOS, and `~/.local/share/agentv/rules` on Linux. They are loaded with the built-in pack when `agentvd` starts. A custom rule can only add detections: a rule id that already exists is refused.

## A complete example

```yaml
id: custom.terraform_apply
description: An agent ran terraform apply.
severity: warn            # log | warn | pause
mode: watch               # watch | enforce (only enforce can pause)
actions: [exec]           # which actions the rule looks at
when: 'cmds.exists(c, c.name == "terraform" && "apply" in c.args)'
exceptions:
  - 'workspace.endsWith("/sandbox")'
explain: "terraform apply in {workspace}"
tests:
  tp:                     # must fire
    - {tool: Bash, input: {command: "terraform apply -auto-approve"}}
  fp:                     # must not fire
    - {tool: Bash, input: {command: "terraform plan"}}
```

Check it before restarting `agentvd`:

```
agentv rules test
```

This runs every fixture of the built-in pack and of your custom rules. `agentv doctor` also reports custom rules that don't compile. `agentvd` leaves them out and keeps running on the built-in pack.

## Fields

| Field | Meaning |
|---|---|
| `id` | Unique, dotted. Use your own prefix (`custom.`, `acme.`). |
| `description` | One sentence, shown in the tray and dashboard. |
| `severity` | `log`, `warn` or `pause`. |
| `mode` | `watch` (never pauses) or `enforce`. Users and organisation policy can override it. |
| `actions` | Any of `exec`, `file_read`, `file_write`, `net_request`, `llm_call`, `mcp_call`, `package_install`, `git_op`. |
| `phase` | `pre` (the default: an action about to happen) or `post` (content an action returned, such as a fetched page). |
| `when` | A CEL expression; the rule fires when it is true. |
| `exceptions` | CEL expressions; any true one cancels the rule. |
| `scope.workspaces` | Optional globs of workspaces the rule applies to. |
| `explain` | The message, with `{tool}`, `{target}`, `{path}`, `{workspace}` filled in. |
| `tests.tp`, `tests.fp` | Fixtures in the Claude Code tool-call shape: `tool`, `input`, optional `cwd`. Fixture home is `/home/dev` and workspace `/work/app`. |

## What a condition can use

| Name | Type | Notes |
|---|---|---|
| `action`, `tool`, `target` | string | `target` is the command line, path or URL |
| `path` | string | normalised absolute path, for file actions |
| `raw` | string | the raw command line |
| `cwd`, `workspace`, `git_branch` | string | |
| `home`, `tmp`, `os`, `shield_dir` | string | `os` is `windows`, `darwin` or `linux` |
| `cmds` | list | each parsed command in a shell line: `name`, `args`, `paths`, `writes` (files it creates or changes), `piped_to`, `piped_from`, `run_by` (the interpreter that runs its output as code, as in `curl … \| sh`, else empty), `sudo`. Pipes, `&&`, `$(…)`, `bash -c`, `sudo`, `xargs`, `find -exec` and `eval` are unwrapped |
| `details` | map | layer-specific fields (for example `host`, `method`, `model` for network events) |
| `secrets` | list | ids of secret detectors that matched the payload |
| `session` | map | per-session state, such as `session.tainted` after a likely prompt injection |

Functions: `glob(path, [patterns])` (`~` is home, `**` crosses folders), `within(path, dir)`, `lower_all(list)`, `positional(args)`, `shortflags(args)`, `prod(value)` (true if it matches an organisation prod pattern). Standard CEL string functions (`contains`, `startsWith`, `matches`) are available too.

## Good rules

* Prefer a narrow `when` plus a test for each false positive you can think of. A flag nobody trusts is worse than no flag.
* Keep new rules in `watch` for a week and look at what they flag before enforcing them.
* Never put a secret in a rule. Rules see redacted text only.
