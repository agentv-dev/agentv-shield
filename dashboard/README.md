# AgentV Shield team dashboard

Web app and API for teams: devices upload metadata of agent activity, admins push signed rule policies, and everyone gets the weekly risk report, spend and waste analytics, fleet search and alerts.

Next.js 16 · PostgreSQL 13+ · Node 20+ (the Docker image uses Node 24).

## Run it

```powershell
npm ci
npx next build
$env:DATABASE_URL = "postgres://user:pass@127.0.0.1:5432/agentv"
$env:DASHBOARD_SECRET_KEY = "<32 random bytes, base64>"   # back it up
$env:DASHBOARD_URL = "https://shield.example.com"
node .next/standalone/server.js     # copy .next/static next to it first (the Dockerfile does)
```

On first start the server applies the database migrations and, while no account exists, prints a one-time **setup token** in its log. Open `/setup`, paste it, and create the organisation and owner account. More people join by invitation (Members page).

Self-hosting with Docker Compose or Kubernetes: see `../deploy/compose/` and `../deploy/helm/agentv-dashboard/`. Put TLS in front: devices only connect to `https` dashboards (plain `http` only on the same machine).

## Settings

| Variable | |
|---|---|
| `DATABASE_URL` | PostgreSQL connection string (required) |
| `DASHBOARD_SECRET_KEY` | 32 bytes, base64. Encrypts organisation signing keys and channel secrets (required) |
| `DASHBOARD_URL` | Public address, used in links, enrolment commands and cookie security (required) |
| `SMTP_URL`, `SMTP_FROM` | Email alerts and weekly reports (nodemailer URL) |
| `DASHBOARD_SETUP_TOKEN` | Use this setup token instead of a random one |
| `ALLOW_PRIVATE_WEBHOOKS=1` | Let alert channels reach private/internal addresses (an internal SIEM) |
| `ALLOW_HTTP_WEBHOOKS=1` | Allow plain-http alert destinations |
| `TRUST_PROXY=1` | Behind a reverse proxy: take the client address your proxy appended to `X-Forwarded-For` (use `2` for two proxies in a row). Without it no header is trusted and rate limits are shared by all clients, so run behind a proxy in production. |
| `DASHBOARD_WORKER=0` | Do not run background jobs in this instance |
| `DATABASE_POOL_MAX` | Connection pool size (default 10) |

## Connecting a device

Devices page → **Create enrolment token**, then on each machine:

```powershell
agentv team join https://shield.example.com --token ase_...
```

Uploaded by default: agent, action, target with secrets removed (home folder as `~`), rule, severity, decision, model, tokens, cost, session and the workspace's folder name. Never uploaded: prompt text, file contents, request bodies. Redacted details only if the organisation's signed policy turns on "Also upload redacted event details".

## Device API

| | |
|---|---|
| `POST /api/v1/enroll` | `{token, device_secret, device}` → `{org_id, org_name, device_id, policy_key}` |
| `POST /api/v1/device/events` | Bearer device secret; `{device, events[≤1000]}` → `{accepted, rejected, policy_version}` |
| `GET /api/v1/device/policy` | `{payload, sig}`: base64 JSON policy and its Ed25519 signature |
| `POST /api/v1/device/leave` | Removes the device |
| `GET /api/health` | `{status, schema}` |

## Development

```powershell
npm run dev
npm run typecheck
$env:TEST_DATABASE_URL = "postgres://.../agentv_test"; npm test   # Postgres tests are skipped without it
```

The rule list (`lib/rules-catalog.json`) is generated from the daemon's rule pack: `agentv rules list --catalog > dashboard/lib/rules-catalog.json` (a Go test fails when it is out of date).
