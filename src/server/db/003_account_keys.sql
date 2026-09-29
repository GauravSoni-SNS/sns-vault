-- Account identity keys: the second way to prove who you are (Part III §1b).
--
-- A passkey is the stronger credential and stays the default, but it is bound to
-- one device's authenticator. This table holds the alternative: an Ed25519
-- public key the client re-derives from the master passphrase and the salt below
-- whenever it needs to sign in, from any browser, storing nothing.
--
-- What is NOT here, and must never be: the passphrase, anything derived from it
-- that could be verified without the salt, or any private key. The server can
-- verify a signature. That is the whole of its power over an account.

BEGIN;

CREATE TABLE account_keys (
  id            uuid PRIMARY KEY,
  user_id       uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  -- The handle the user types to reach their account. Case-folded on the way in
  -- so "Alice" and "alice" cannot become two accounts a phisher could confuse.
  label         text NOT NULL UNIQUE CHECK (label = lower(label) AND char_length(label) BETWEEN 3 AND 64),
  public_key    bytea NOT NULL CHECK (octet_length(public_key) = 32),
  -- Issued by the server at registration and returned to anyone who asks for
  -- this label: the client cannot re-derive the key without it.
  salt          bytea NOT NULL CHECK (octet_length(salt) = 16),
  -- The Argon2id parameters this key was derived under. Stored because the
  -- client must reproduce them exactly, and because raising the defaults later
  -- must not lock anyone out of an account derived under the old ones.
  kdf_mem_kib   integer NOT NULL,
  kdf_iterations integer NOT NULL,
  kdf_parallelism smallint NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  last_used_at  timestamptz
);
CREATE INDEX ON account_keys (user_id);

-- Two new challenge purposes. The CHECK is the reason a challenge minted for one
-- ceremony cannot be consumed by another: it is a database constraint, not an
-- application convention.
ALTER TABLE auth_challenges DROP CONSTRAINT auth_challenges_purpose_check;
ALTER TABLE auth_challenges ADD CONSTRAINT auth_challenges_purpose_check
  CHECK (purpose IN ('register', 'login', 'key_register', 'key_login'));

-- A challenge for an account-key ceremony is issued before the caller has proved
-- anything, so it carries the label it was minted for. Verification refuses a
-- signature whose label differs from this one.
ALTER TABLE auth_challenges ADD COLUMN label text;
-- For a registration, the salt the server minted for this ceremony. The client
-- derived its key under this value, and the row is what proves the salt was
-- ours rather than one the client picked for itself.
ALTER TABLE auth_challenges ADD COLUMN salt bytea;

-- Server-side secrets that must survive a restart.
--
-- The only entry today is the key behind the decoy salt returned for unknown
-- account labels. It has to be stable: a decoy that changed between requests
-- would announce, by changing, which labels are real.
CREATE TABLE server_secrets (
  name        text PRIMARY KEY,
  secret      bytea NOT NULL CHECK (octet_length(secret) = 32),
  created_at  timestamptz NOT NULL DEFAULT now()
);

COMMIT;
