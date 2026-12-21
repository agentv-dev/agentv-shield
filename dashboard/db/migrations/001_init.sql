-- AgentV Shield dashboard schema v1 (PostgreSQL 13+).

CREATE TABLE orgs (
  id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name               text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
  created_at         timestamptz NOT NULL DEFAULT now(),
  -- Ed25519 policy signing key. Devices pin the public key at enrolment;
  -- the private key is sealed with the server key (DASHBOARD_SECRET_KEY).
  policy_public_key  text NOT NULL,
  policy_private_key bytea NOT NULL,
  retention_days     int NOT NULL DEFAULT 90 CHECK (retention_days BETWEEN 7 AND 3650),
  weekly_report      boolean NOT NULL DEFAULT true
);

CREATE TABLE users (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  email          text NOT NULL UNIQUE CHECK (email = lower(email)),
  name           text NOT NULL DEFAULT '',
  password_hash  text NOT NULL,
  created_at     timestamptz NOT NULL DEFAULT now(),
  failed_logins  int NOT NULL DEFAULT 0,
  locked_until   timestamptz
);

CREATE TABLE memberships (
  org_id   uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  user_id  uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role     text NOT NULL CHECK (role IN ('owner', 'admin', 'viewer')),
  PRIMARY KEY (org_id, user_id)
);

CREATE TABLE web_sessions (
  id_hash     bytea PRIMARY KEY,
  user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  org_id      uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  created_at  timestamptz NOT NULL DEFAULT now(),
  expires_at  timestamptz NOT NULL,
  last_seen   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX web_sessions_user ON web_sessions(user_id);

CREATE TABLE invites (
  token_hash  bytea PRIMARY KEY,
  org_id      uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  email       text NOT NULL,
  role        text NOT NULL CHECK (role IN ('admin', 'viewer')),
  created_by  uuid REFERENCES users(id) ON DELETE SET NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  expires_at  timestamptz NOT NULL,
  used_at     timestamptz
);

CREATE TABLE enrol_tokens (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id      uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  token_hash  bytea NOT NULL UNIQUE,
  label       text NOT NULL DEFAULT '',
  created_by  uuid REFERENCES users(id) ON DELETE SET NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  expires_at  timestamptz NOT NULL,
  max_uses    int NOT NULL DEFAULT 1 CHECK (max_uses BETWEEN 1 AND 10000),
  uses        int NOT NULL DEFAULT 0,
  revoked_at  timestamptz
);

CREATE TABLE devices (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id          uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  secret_hash     bytea NOT NULL UNIQUE,
  hostname        text NOT NULL DEFAULT '',
  os              text NOT NULL DEFAULT '',
  arch            text NOT NULL DEFAULT '',
  os_user         text NOT NULL DEFAULT '',
  version         text NOT NULL DEFAULT '',
  enrol_token_id  uuid REFERENCES enrol_tokens(id) ON DELETE SET NULL,
  enrolled_at     timestamptz NOT NULL DEFAULT now(),
  last_seen       timestamptz,
  events_total    bigint NOT NULL DEFAULT 0,
  revoked_at      timestamptz,
  left_at         timestamptz
);
CREATE INDEX devices_org ON devices(org_id);

CREATE TABLE events (
  org_id        uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  id            text NOT NULL,
  device_id     uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  ts            timestamptz NOT NULL,
  received_at   timestamptz NOT NULL DEFAULT now(),
  agent         text NOT NULL DEFAULT '',
  agent_version text NOT NULL DEFAULT '',
  model         text NOT NULL DEFAULT '',
  session_id    text NOT NULL DEFAULT '',
  repo          text NOT NULL DEFAULT '',
  layer         text NOT NULL DEFAULT '',
  action_type   text NOT NULL DEFAULT '',
  tool          text NOT NULL DEFAULT '',
  target        text NOT NULL DEFAULT '',
  severity      text NOT NULL CHECK (severity IN ('log', 'warn', 'pause')),
  rule_ids      text[] NOT NULL DEFAULT '{}',
  decision      text NOT NULL DEFAULT '',
  tokens_in     bigint NOT NULL DEFAULT 0,
  tokens_out    bigint NOT NULL DEFAULT 0,
  cost_usd      double precision NOT NULL DEFAULT 0,
  redactions    jsonb,
  details       jsonb,
  PRIMARY KEY (org_id, id)
);
CREATE INDEX events_org_ts ON events(org_id, ts DESC);
CREATE INDEX events_org_flagged ON events(org_id, ts DESC) WHERE severity <> 'log';
CREATE INDEX events_org_session ON events(org_id, session_id, ts);
CREATE INDEX events_org_device ON events(org_id, device_id, ts DESC);
CREATE INDEX events_rules ON events USING gin (rule_ids);

CREATE TABLE policies (
  org_id          uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  version         int NOT NULL CHECK (version > 0),
  rules           jsonb NOT NULL,
  trusted_domains jsonb NOT NULL,
  upload_content  boolean NOT NULL DEFAULT false,
  payload         text NOT NULL,
  sig             text NOT NULL,
  note            text NOT NULL DEFAULT '',
  created_by      uuid REFERENCES users(id) ON DELETE SET NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (org_id, version)
);

CREATE TABLE channels (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id        uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  kind          text NOT NULL CHECK (kind IN ('slack', 'teams', 'webhook', 'email', 'splunk', 'datadog')),
  name          text NOT NULL,
  -- URLs, tokens and addresses, sealed with the server key.
  config_sealed bytea NOT NULL,
  -- warn | pause: alert threshold; 'all' streams every event (SIEM).
  min_severity  text NOT NULL CHECK (min_severity IN ('all', 'warn', 'pause')),
  weekly_report boolean NOT NULL DEFAULT false,
  enabled       boolean NOT NULL DEFAULT true,
  created_at    timestamptz NOT NULL DEFAULT now(),
  last_ok       timestamptz,
  last_error    text,
  last_error_at timestamptz
);

-- Postgres-backed job queue (FOR UPDATE SKIP LOCKED).
CREATE TABLE jobs (
  id           bigserial PRIMARY KEY,
  kind         text NOT NULL,
  payload      jsonb NOT NULL,
  dedupe_key   text UNIQUE,
  run_at       timestamptz NOT NULL DEFAULT now(),
  attempts     int NOT NULL DEFAULT 0,
  max_attempts int NOT NULL DEFAULT 8,
  locked_until timestamptz,
  last_error   text,
  done_at      timestamptz,
  failed_at    timestamptz,
  created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX jobs_due ON jobs(run_at) WHERE done_at IS NULL AND failed_at IS NULL;

CREATE TABLE audit_log (
  id       bigserial PRIMARY KEY,
  org_id   uuid REFERENCES orgs(id) ON DELETE CASCADE,
  user_id  uuid REFERENCES users(id) ON DELETE SET NULL,
  action   text NOT NULL,
  target   text NOT NULL DEFAULT '',
  at       timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_org ON audit_log(org_id, at DESC);

CREATE TABLE kv (
  k text PRIMARY KEY,
  v text NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now()
);
