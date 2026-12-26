# Security policy

AgentV Shield watches what AI agents do on developers' machines, so its own security matters. Thank you for helping keep it safe.

## Reporting a vulnerability

**Do not open a public issue for security problems.**

Report privately through **GitHub private vulnerability reporting**: the [Report a vulnerability](https://github.com/agentv-dev/agentv-shield/security/advisories/new) button on the repository's Security tab. Only the maintainers can see the report.

Please include:
- the affected component (daemon, CLI, gateway, MCP proxy, sensor, tray app, VS Code extension, installer, update channel, dashboard),
- the version (`agentv version`) and operating system,
- steps to reproduce or a proof of concept,
- the impact you see.

## What to expect

| Step | Target time |
|---|---|
| Acknowledgement | within 3 business days |
| First assessment (accepted / need more info / not a vulnerability) | within 10 business days |
| Fix for critical and high issues | as fast as possible, normally within 30 days |
| Public advisory | after a fix is released, coordinated with you |

We credit reporters in the advisory unless you prefer to stay anonymous. We do not currently run a paid bug bounty.

## Scope

In scope: everything in this repository and released binaries, installers, the update channel and the hosted dashboard.

Of particular interest:
- bypassing detection or a Pause decision from an agent process,
- reading AgentV Shield's data, tokens or keys from another account or process,
- remote access to the local APIs (hook endpoint, admin API, gateway),
- tampering with updates, release signatures or organisation policies,
- secrets that survive redaction into storage or uploads,
- cross-organisation access in the dashboard.

Known, documented limitations are listed in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) (section 5), for example that a program running as the same OS user can stop the daemon unless the privileged sensor or managed settings are in use. Reports that improve on these are still welcome.

Out of scope: denial of service by flooding, social engineering, physical access, issues only in unsupported versions, and findings from automated scanners without a demonstrated impact.

## Safe harbour

We will not pursue legal action against good-faith research that follows this policy: test only against your own installations and accounts, do not access other people's data, do not degrade the hosted service, and give us reasonable time to fix before disclosure.

## Supported versions

Only the latest release on the stable channel receives security fixes. `agentv update` installs it.

## Verifying releases

Every download is listed with its SHA-256 in `SHA256SUMS`, which is signed (Ed25519, `SHA256SUMS.sig`). `agentv update` always checks the signature. `install.sh` checks it when OpenSSL 3 is present, and otherwise checks the checksum only, as `install.ps1` does. Releases up to 0.9.0-rc.1 do not list the `.msi`, `.deb` and `.rpm` files.

Release signing public key (key id `018d61b5e1997b38`):

```
vFUmfoqGNInDxeYeiJ43kA3N1DEFVUkw9t7WzaX08zw=
```

This key is built into every binary. If a release is ever signed with a different key, treat it as untrusted and report it.

Windows and macOS code signing (Authenticode, Apple Developer ID) is not set up yet, so first runs show an "unknown publisher" warning.
