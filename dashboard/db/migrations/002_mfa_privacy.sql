-- Two-step sign-in (TOTP, RFC 6238) and recovery codes.
ALTER TABLE users
  ADD COLUMN totp_secret      bytea,                 -- sealed with the server key, bound to the user id
  ADD COLUMN totp_pending     bytea,                 -- sealed secret while being set up
  ADD COLUMN totp_enabled_at  timestamptz,
  ADD COLUMN totp_last_step   bigint NOT NULL DEFAULT 0; -- last accepted 30-second step (no replay)

CREATE TABLE recovery_codes (
  user_id    uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash  bytea NOT NULL,
  used_at    timestamptz,
  PRIMARY KEY (user_id, code_hash)
);

-- A password that was correct, waiting for the second step (5 minutes, 5 tries).
CREATE TABLE mfa_challenges (
  id_hash     bytea PRIMARY KEY,
  user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  org_id      uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  expires_at  timestamptz NOT NULL,
  attempts    int NOT NULL DEFAULT 0
);
CREATE INDEX mfa_challenges_user ON mfa_challenges(user_id);
