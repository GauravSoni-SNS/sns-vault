-- Shared vaults (docs/ORGANIZATIONS_PLAN.md, layer 2).
--
-- Everything stored here is either public (a person's sharing public key) or
-- locked (a shared vault's name, its key sealed to one member, its items). The
-- server can say who has access; it cannot open anything.

BEGIN;

-- A person's sharing public key (core: shared::sharing_public). Public by
-- design: co-members of an organisation read it to grant access.
CREATE TABLE user_sharing_keys (
  user_id     uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  public_key  bytea NOT NULL CHECK (octet_length(public_key) = 32),
  updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE shared_vaults (
  id              uuid PRIMARY KEY,
  org_id          uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  -- The name, sealed under the shared key of `name_generation`.
  name_sealed     bytea NOT NULL CHECK (octet_length(name_sealed) <= 512),
  name_generation integer NOT NULL,
  key_generation  integer NOT NULL DEFAULT 1 CHECK (key_generation BETWEEN 1 AND 65535),
  -- Someone lost access and the key has not been changed since: what is saved
  -- now would still be readable with the key they held. Managers are told.
  rotation_due    boolean NOT NULL DEFAULT false,
  item_seq        bigint NOT NULL DEFAULT 0,
  created_by      uuid REFERENCES users(id) ON DELETE SET NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  deleted_at      timestamptz
);
CREATE INDEX ON shared_vaults (org_id);

-- Access = a grant for the current key generation. Grants for older
-- generations are kept so items not yet re-sealed stay readable to those who
-- still have access; removing someone deletes all of theirs.
CREATE TABLE shared_vault_grants (
  shared_id   uuid NOT NULL REFERENCES shared_vaults(id) ON DELETE CASCADE,
  user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  generation  integer NOT NULL,
  grant_box   bytea NOT NULL CHECK (octet_length(grant_box) <= 512),
  can_manage  boolean NOT NULL DEFAULT false,
  granted_by  uuid REFERENCES users(id) ON DELETE SET NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (shared_id, user_id, generation)
);
CREATE INDEX ON shared_vault_grants (user_id);

CREATE TABLE shared_items (
  shared_id       uuid NOT NULL REFERENCES shared_vaults(id) ON DELETE CASCADE,
  id              uuid NOT NULL,
  revision        bigint NOT NULL CHECK (revision >= 1),
  key_generation  integer NOT NULL,
  envelope        bytea NOT NULL,
  is_tombstone    boolean NOT NULL DEFAULT false,
  seq             bigint NOT NULL,
  author          uuid REFERENCES users(id) ON DELETE SET NULL,
  updated_at      timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (shared_id, id)
);
CREATE INDEX ON shared_items (shared_id, seq);

-- ---------------------------------------------------------------- row-level security
-- A shared vault, its grants and items are visible to members of its
-- organisation; the API narrows that to people holding a grant.

ALTER TABLE shared_vaults ENABLE ROW LEVEL SECURITY;
CREATE POLICY org_rows ON shared_vaults
  USING (org_id IN (SELECT app_org_ids()))
  WITH CHECK (org_id IN (SELECT app_org_ids()));

ALTER TABLE shared_vault_grants ENABLE ROW LEVEL SECURITY;
CREATE POLICY org_rows ON shared_vault_grants
  USING (shared_id IN (SELECT id FROM shared_vaults))
  WITH CHECK (shared_id IN (SELECT id FROM shared_vaults));

ALTER TABLE shared_items ENABLE ROW LEVEL SECURITY;
CREATE POLICY org_rows ON shared_items
  USING (shared_id IN (SELECT id FROM shared_vaults))
  WITH CHECK (shared_id IN (SELECT id FROM shared_vaults));

-- user_sharing_keys holds public keys only and is read across organisations'
-- members; the API decides who may read whose.

COMMIT;
