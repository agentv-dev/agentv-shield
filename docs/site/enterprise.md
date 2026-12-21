# Enterprise deployment

## Packages

| Platform | Package | Notes |
|---|---|---|
| Windows | MSI (`agentv-<version>-x64.msi`) | Installs into Program Files for all users and starts `agentvd` per user at login (never as SYSTEM). Silent: `msiexec /i agentv.msi /qn`. |
| Windows | winget `AgentVShield.AgentVShield` | Per user. |
| macOS | Homebrew formula, or the signed archive | Start with `brew services start agentv`. |
| Linux | `.deb` / `.rpm` | Installs a systemd **user** unit: `systemctl --user enable --now agentv`. |

All releases ship with SHA-256 checksums signed with the AgentV Shield release key, a CycloneDX SBOM per platform and SLSA build provenance.

## Enrolling devices

Create an enrolment token on the dashboard's Devices page, then on each device:

```
agentv team join https://shield.example.com --token ase_…
```

With Intune or Jamf, run that as a per-user script after the package is installed. The device sends metadata only (see Privacy), and pulls the organisation's signed policy.

## Policy

Rule modes set in the dashboard are signed with the organisation's key and pushed to devices. They override local settings: a user can't relax a rule the organisation enforces. A policy that fails its signature check is ignored, and the device reports it.

## Self-hosting the dashboard

`deploy/compose` (Docker Compose) and `deploy/helm` (Kubernetes) run the dashboard with PostgreSQL. It is free and open source like the rest of AgentV Shield. See `dashboard/README.md`.

## Command-line agents in CI or on shared machines

Use `agentv run -- <agent>` inside the job, so the agent's process tree and network traffic are captured even without hooks.

## Kernel sensor

On Windows, `agentv-sensor.exe` (in the release archive) adds kernel-level file visibility. It must run elevated, as the same user as `agentvd`; deploy it as a scheduled task with "Run with highest privileges" at logon. On macOS (Endpoint Security) and Linux (fanotify/eBPF) the sensor is not available yet.

## Updates

`agentv update` installs signed releases from the stable or beta channel and keeps the previous version for `agentv update --rollback`. Fleets managed by MDM should update through their package instead.
