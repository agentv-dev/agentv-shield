# Contributing to AgentV Shield

Thanks for helping. Detection rules, false-positive fixes, new agent integrations, docs and bug reports are all welcome.

## Before you start

- **Security issues:** never in public. See [SECURITY.md](SECURITY.md).
- **Bigger changes** (a new capture layer, a change to the event schema, a new dependency): open an issue first so we can agree on the approach. Architecture decisions are recorded in [docs/DECISIONS.md](docs/DECISIONS.md).
- Be kind: see the [Code of Conduct](CODE_OF_CONDUCT.md).

## Developer setup

| Part | Needs |
|---|---|
| Daemon, CLI, rules, gateway | Go (version in `go.mod`) |
| Tray app (`desktop/`) | Rust stable, Node 24+, platform WebView (WebView2 on Windows) |
| VS Code extension (`vscode/`) | Node 24+ |

```sh
go build -o bin/ ./cmd/...
go test ./...
go vet ./...
```

Run `bin/agentv doctor` to check a local setup.

## Pull request checklist

- Tests pass: `go test ./...` (and `npm test` in any JS package you touched).
- `gofmt` clean, `go vet` and `staticcheck ./...` clean.
- **New or changed rules** need true-positive *and* false-positive fixtures, and must keep the benign corpus clean: `agentv rules test`. Low false positives matter more than catching everything.
- No new dependency without a reason in the PR description (we prefer few, well-maintained, pinned dependencies).
- User-visible change: add a line to `CHANGELOG.md` under "Unreleased".
- Never commit real secrets, even expired ones. Use obviously fake test values.
- Privacy: do not add code that stores or uploads prompt text, file content or command output by default.

## Writing a detection rule

See the [rule authoring guide](docs/site/rules.md). Rules live in `rules/pack/*.yaml`; each has an id, description, severity, mode, CEL condition, explanation and fixtures.

## Sign your commits (DCO)

We use the [Developer Certificate of Origin](https://developercertificate.org/). By signing off you state that you wrote the change or have the right to submit it under the project's licence. Add a sign-off line to every commit:

```sh
git commit -s -m "Explain what changed"
```

This adds `Signed-off-by: Your Name <you@example.com>`. Pull requests without sign-off cannot be merged.

## Licence

By contributing you agree that your contribution is licensed under the licence in the repository's `LICENSE` file.
