-- L7: device approval, guardians, and the guardian relay (Part III §4, Part IX).
--
-- The rule every table here follows: the server moves opaque, signed or sealed
-- bytes between devices and enforces expiry and single use. It never decides
-- who is trusted — that lives in the signed manifest, which it cannot forge —
-- and it never sees what a request is for.

BEGIN;

-- A session is either a full vault session or a guardian session. A guardian
-- session can reach the relay and read the (public) manifest, and nothing else:
-- no vault header, no records, no files. The route guard enforces it, and the
-- column makes the distinction impossible to lose.
ALTER TABLE sessions ADD COLUMN scope text NOT NULL DEFAULT 'vault'
  CHECK (scope IN ('vault', 'guardian'));
-- For a guardian session, the guardian's Ed25519 key. Relay requests are
-- addressed to it; the session can only collect requests addressed to itself.
ALTER TABLE sessions ADD COLUMN guardian_key bytea
  CHECK (guardian_key IS NULL OR octet_length(guardian_key) = 32);
ALTER TABLE sessions ADD CONSTRAINT guardian_session_has_key
  CHECK ((scope = 'guardian') = (guardian_key IS NOT NULL));

-- A device asking to join. The two devices compute the short authentication
-- string from these keys and the nonce; the server relays them and learns
-- nothing it could use, because a substituted key changes the string.
CREATE TABLE device_enrolments (
  id                 uuid PRIMARY KEY,
  user_id            uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  sign_pub           bytea NOT NULL CHECK (octet_length(sign_pub) = 32),
  dh_pub             bytea NOT NULL CHECK (octet_length(dh_pub) = 32),
  platform           text NOT NULL CHECK (char_length(platform) <= 64),
  nonce              bytea NOT NULL CHECK (octet_length(nonce) = 16),
  approver_sign_pub  bytea CHECK (approver_sign_pub IS NULL OR octet_length(approver_sign_pub) = 32),
  approver_dh_pub    bytea CHECK (approver_dh_pub IS NULL OR octet_length(approver_dh_pub) = 32),
  status             text NOT NULL DEFAULT 'pending'
                     CHECK (status IN ('pending', 'claimed', 'approved', 'rejected')),
  created_at         timestamptz NOT NULL DEFAULT now(),
  expires_at         timestamptz NOT NULL
);
CREATE INDEX ON device_enrolments (user_id, created_at DESC);

-- A guardian being paired. The code is shown on the vault device and typed on
-- the guardian; only its hash is stored, so a database read does not hand out
-- live pairing codes.
CREATE TABLE guardian_pairings (
  id                 uuid PRIMARY KEY,
  user_id            uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash          bytea NOT NULL UNIQUE CHECK (octet_length(code_hash) = 32),
  device_sign_pub    bytea NOT NULL CHECK (octet_length(device_sign_pub) = 32),
  device_dh_pub      bytea NOT NULL CHECK (octet_length(device_dh_pub) = 32),
  vault_id           uuid NOT NULL,
  identity_pub       bytea NOT NULL CHECK (octet_length(identity_pub) = 32),
  nonce              bytea NOT NULL CHECK (octet_length(nonce) = 16),
  guardian_sign_pub  bytea CHECK (guardian_sign_pub IS NULL OR octet_length(guardian_sign_pub) = 32),
  guardian_dh_pub    bytea CHECK (guardian_dh_pub IS NULL OR octet_length(guardian_dh_pub) = 32),
  status             text NOT NULL DEFAULT 'open'
                     CHECK (status IN ('open', 'redeemed', 'confirmed', 'cancelled')),
  created_at         timestamptz NOT NULL DEFAULT now(),
  expires_at         timestamptz NOT NULL
);
CREATE INDEX ON guardian_pairings (user_id, created_at DESC);

-- The relay. Each row is one reveal request and, later, its answer. Both are
-- sealed end to end between two devices the server cannot impersonate.
--
-- Expiry and single use are enforced HERE rather than trusted to clients: a
-- request older than its expiry cannot be collected by a guardian, and an
-- answer can be collected exactly once.
CREATE TABLE relay_messages (
  id                     uuid PRIMARY KEY,
  user_id                uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  guardian_key           bytea NOT NULL CHECK (octet_length(guardian_key) = 32),
  request                bytea NOT NULL,
  response               bytea,
  created_at             timestamptz NOT NULL DEFAULT now(),
  expires_at             timestamptz NOT NULL,
  responded_at           timestamptz,
  response_collected_at  timestamptz
);
CREATE INDEX ON relay_messages (guardian_key, created_at);
CREATE INDEX ON relay_messages (user_id, created_at);

COMMIT;
