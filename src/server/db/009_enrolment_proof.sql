-- 009: automatic device approval (owner decision 2026-10-13).
--
-- A device that signs in with the account name and main password, and so can
-- open the vault, attaches a proof to its enrolment: a value sealed under the
-- vault's guard key and bound to its own two public keys. Any approved device
-- of the same vault can check it and add the new device without the six-digit
-- comparison. The server only carries the proof; it holds no key that could
-- make or open one, so it still cannot slip a device of its own into the roster.

ALTER TABLE device_enrolments ADD COLUMN IF NOT EXISTS proof bytea;

ALTER TABLE device_enrolments
  ADD CONSTRAINT device_enrolments_proof_size CHECK (proof IS NULL OR octet_length(proof) <= 256);
