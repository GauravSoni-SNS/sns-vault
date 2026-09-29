-- The signed manifest and head attestations (Part IV).
--
-- Everything here is opaque to the server. It stores signed bytes, orders them,
-- and hands them back. It cannot produce a manifest, cannot alter one without
-- the signature failing on the client, and — because of the trigger below —
-- cannot wind the counter backwards even if the application process is taken
-- over, because that rule lives in the database rather than in application code.

BEGIN;

CREATE TABLE vault_manifests (
  vault_id       uuid NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
  counter        bigint NOT NULL CHECK (counter > 0),
  envelope       bytea NOT NULL,
  -- BLAKE3 of the envelope, as the client computed it. Stored for lookup only;
  -- the client recomputes it and never trusts this value.
  envelope_hash  bytea NOT NULL CHECK (octet_length(envelope_hash) = 32),
  created_at     timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (vault_id, counter)
);

-- The current head, kept separately so monotonicity is a single-row rule.
CREATE TABLE vault_manifest_head (
  vault_id    uuid PRIMARY KEY REFERENCES vaults(id) ON DELETE CASCADE,
  counter     bigint NOT NULL,
  updated_at  timestamptz NOT NULL DEFAULT now()
);

-- The same treatment the sync cursor already gets. A rollback here would let a
-- compromised API replay an old manifest that still has a valid signature, which
-- is precisely the attack the counter exists to stop.
CREATE OR REPLACE FUNCTION assert_manifest_monotonic() RETURNS trigger AS $$
BEGIN
  IF NEW.counter <= OLD.counter THEN
    RAISE EXCEPTION 'manifest counter must increase (% -> %)', OLD.counter, NEW.counter;
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER manifest_head_monotonic
  BEFORE UPDATE ON vault_manifest_head
  FOR EACH ROW EXECUTE FUNCTION assert_manifest_monotonic();

-- One attestation per device: what head that device last saw, signed by it.
-- Devices read each other's rows to detect a split view (Part IV §4).
CREATE TABLE device_attestations (
  vault_id       uuid NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
  device_pubkey  bytea NOT NULL CHECK (octet_length(device_pubkey) = 32),
  counter        bigint NOT NULL,
  envelope_hash  bytea NOT NULL CHECK (octet_length(envelope_hash) = 32),
  attested_at    bigint NOT NULL,
  signature      bytea NOT NULL CHECK (octet_length(signature) = 64),
  updated_at     timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (vault_id, device_pubkey)
);

-- A device's own view of history only moves forward too.
CREATE TRIGGER attestation_monotonic
  BEFORE UPDATE ON device_attestations
  FOR EACH ROW EXECUTE FUNCTION assert_manifest_monotonic();

COMMIT;
