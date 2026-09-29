-- SNS Vault — initial schema (master spec, Part XII).
--
-- Every column here is either ciphertext or non-secret structural data. There is
-- no column anywhere in this schema that could hold a password, a document, a
-- filename, or a key. That is a property to check on every future migration, not
-- just this one.

BEGIN;

-- ---------------------------------------------------------------- roles
-- The application connects as a least-privilege role. Migrations run as the
-- owner, which the application never uses (Part XI §4).
-- Created by the bootstrap script, not here, because roles are cluster-wide.

CREATE TABLE users (
  id          uuid PRIMARY KEY,
  status      text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'deleted')),
  region      text NOT NULL DEFAULT 'local',
  created_at  timestamptz NOT NULL DEFAULT now(),
  deleted_at  timestamptz
);

-- WebAuthn / passkey credentials. Public keys only: nothing here authenticates
-- anyone by itself, and nothing here decrypts anything.
CREATE TABLE authenticators (
  id             uuid PRIMARY KEY,
  user_id        uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  credential_id  bytea NOT NULL UNIQUE,
  public_key     bytea NOT NULL,
  sign_count     bigint NOT NULL DEFAULT 0,
  transports     text[],
  created_at     timestamptz NOT NULL DEFAULT now(),
  last_used_at   timestamptz
);
CREATE INDEX ON authenticators (user_id);

-- Opaque server-side sessions. No JWT: authorization state never leaves the
-- server, and revocation is immediate (Part III §2).
CREATE TABLE sessions (
  id              uuid PRIMARY KEY,
  user_id         uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_id       uuid,
  token_hash      bytea NOT NULL UNIQUE,   -- SHA-256 of the bearer token; the token itself is never stored
  created_at      timestamptz NOT NULL DEFAULT now(),
  last_seen_at    timestamptz NOT NULL DEFAULT now(),
  expires_at      timestamptz NOT NULL,
  revoked_at      timestamptz
);
CREATE INDEX ON sessions (user_id);
CREATE INDEX ON sessions (expires_at);

-- Short-lived WebAuthn challenges. Single use, and they expire.
CREATE TABLE auth_challenges (
  id          uuid PRIMARY KEY,
  user_id     uuid REFERENCES users(id) ON DELETE CASCADE,
  challenge   bytea NOT NULL,
  purpose     text NOT NULL CHECK (purpose IN ('register', 'login')),
  created_at  timestamptz NOT NULL DEFAULT now(),
  expires_at  timestamptz NOT NULL,
  consumed_at timestamptz
);
CREATE INDEX ON auth_challenges (expires_at);

-- Vault configuration. wrapped_vek is ciphertext the server cannot open.
CREATE TABLE vaults (
  id                    uuid PRIMARY KEY,
  user_id               uuid NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
  format_version        smallint NOT NULL,
  key_generation        smallint NOT NULL,
  header                bytea NOT NULL,      -- the client's own canonical header blob
  storage_bytes_used    bigint NOT NULL DEFAULT 0,
  storage_quota_bytes   bigint NOT NULL DEFAULT 1073741824,
  created_at            timestamptz NOT NULL DEFAULT now(),
  updated_at            timestamptz NOT NULL DEFAULT now()
);

-- Trusted devices. Public keys and platform strings only.
-- NOTE: no device_name column. Device names are USER DATA and live encrypted
-- inside the signed manifest from L6. This table is a transport convenience.
CREATE TABLE devices (
  id            uuid PRIMARY KEY,
  user_id       uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  public_key    bytea NOT NULL,
  platform      text NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  last_seen_at  timestamptz,
  revoked_at    timestamptz
);
CREATE INDEX ON devices (user_id);

-- Encrypted password records.
CREATE TABLE vault_records (
  id              uuid NOT NULL,
  vault_id        uuid NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
  revision        bigint NOT NULL,
  envelope        bytea NOT NULL,          -- sns-record/1, ciphertext
  content_hash    bytea NOT NULL,          -- BLAKE3-256, must match the L6 manifest leaf
  is_tombstone    boolean NOT NULL DEFAULT false,
  author_device   uuid REFERENCES devices(id),
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (vault_id, id)
);
CREATE INDEX ON vault_records (vault_id, updated_at);

-- Encrypted documents: header plus chunk bodies.
CREATE TABLE vault_files (
  id                 uuid NOT NULL,
  vault_id           uuid NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
  revision           bigint NOT NULL,
  header             bytea NOT NULL,       -- sns-file/1, includes the wrapped FCK
  chunk_count        integer NOT NULL,
  ciphertext_bytes   bigint NOT NULL,      -- padded size; true size is inside the header
  content_hash       bytea NOT NULL,
  is_tombstone       boolean NOT NULL DEFAULT false,
  unreferenced_since timestamptz,
  author_device      uuid REFERENCES devices(id),
  created_at         timestamptz NOT NULL DEFAULT now(),
  updated_at         timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (vault_id, id)
);
CREATE INDEX ON vault_files (vault_id, updated_at);

CREATE TABLE vault_file_chunks (
  vault_id    uuid NOT NULL,
  file_id     uuid NOT NULL,
  chunk_index integer NOT NULL,
  ciphertext  bytea NOT NULL,
  chunk_hash  bytea NOT NULL,             -- BLAKE3 of this chunk; makes uploads idempotent
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (vault_id, file_id, chunk_index),
  FOREIGN KEY (vault_id, file_id) REFERENCES vault_files(vault_id, id) ON DELETE CASCADE
);

-- Replay protection: a client-generated operation id may be accepted once.
CREATE TABLE sync_operations (
  id          uuid PRIMARY KEY,
  vault_id    uuid NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
  device_id   uuid REFERENCES devices(id),
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ON sync_operations (vault_id, created_at);

-- Monotonic change counter per vault, so a client can ask "what changed since N".
CREATE TABLE vault_cursor (
  vault_id  uuid PRIMARY KEY REFERENCES vaults(id) ON DELETE CASCADE,
  counter   bigint NOT NULL DEFAULT 0
);

-- Every object carries the cursor value at which it last changed.
ALTER TABLE vault_records ADD COLUMN cursor bigint NOT NULL DEFAULT 0;
ALTER TABLE vault_files   ADD COLUMN cursor bigint NOT NULL DEFAULT 0;
CREATE INDEX ON vault_records (vault_id, cursor);
CREATE INDEX ON vault_files (vault_id, cursor);

-- Security events. Never secrets (Part III §7).
CREATE TABLE audit_events (
  id               uuid PRIMARY KEY,
  user_id          uuid REFERENCES users(id) ON DELETE CASCADE,
  device_id        uuid,
  event_type       text NOT NULL,
  ip_prefix        inet,                  -- truncated to /24 or /48 before insert
  user_agent_class text,
  created_at       timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ON audit_events (user_id, created_at DESC);

-- Rate limiting, server-side and per account.
CREATE TABLE rate_limits (
  bucket      text PRIMARY KEY,
  tokens      double precision NOT NULL,
  updated_at  timestamptz NOT NULL DEFAULT now()
);

-- The cursor only ever advances. Enforced in the database so that neither an
-- application bug nor a compromised application process can wind it backwards.
CREATE FUNCTION assert_cursor_monotonic() RETURNS trigger AS $$
BEGIN
  IF NEW.counter <= OLD.counter THEN
    RAISE EXCEPTION 'vault cursor must strictly increase (% -> %)', OLD.counter, NEW.counter;
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER vault_cursor_monotonic
  BEFORE UPDATE ON vault_cursor
  FOR EACH ROW EXECUTE FUNCTION assert_cursor_monotonic();

-- Audit events are append-only: no UPDATE, no DELETE, for anyone but the owner.
CREATE RULE audit_no_update AS ON UPDATE TO audit_events DO INSTEAD NOTHING;
CREATE RULE audit_no_delete AS ON DELETE TO audit_events DO INSTEAD NOTHING;

COMMIT;
