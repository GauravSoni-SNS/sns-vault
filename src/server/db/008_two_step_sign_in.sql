-- Two-step sign-in for accounts (authenticator-app codes).
--
-- Signing in with an account name proves knowledge of the master passphrase.
-- With two-step sign-in on, that proof alone no longer opens a session: the
-- server hands back a short-lived ticket instead, and only a correct six-digit
-- code (or a one-time recovery code) turns the ticket into a session.
--
-- The authenticator secret is stored encrypted under a server key that is NOT
-- in this database (SNS_TOTP_KEY), bound to the account id. Recovery codes and
-- tickets are stored only as hashes.

BEGIN;

CREATE TABLE IF NOT EXISTS account_two_factor (
  user_id      uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  secret_enc   bytea NOT NULL,            -- AES-256-GCM: nonce ‖ ciphertext ‖ tag
  last_step    bigint NOT NULL DEFAULT 0, -- last accepted 30-second step: no code is accepted twice
  enabled_at   timestamptz,               -- NULL while setup is pending confirmation
  created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS account_recovery_codes (
  id          uuid PRIMARY KEY,
  user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash   bytea NOT NULL UNIQUE,
  used_at     timestamptz
);
CREATE INDEX IF NOT EXISTS account_recovery_codes_user ON account_recovery_codes (user_id);

CREATE TABLE IF NOT EXISTS two_factor_tickets (
  id          uuid PRIMARY KEY,
  user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash  bytea NOT NULL UNIQUE,
  expires_at  timestamptz NOT NULL,
  attempts    integer NOT NULL DEFAULT 0,
  used_at     timestamptz
);
CREATE INDEX IF NOT EXISTS two_factor_tickets_user ON two_factor_tickets (user_id);

COMMIT;
