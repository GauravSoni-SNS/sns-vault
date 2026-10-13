-- 010: undo 009 (enrolment proof), the same day it was added.
--
-- 009 carried a proof for "automatic device approval". It turned out the core
-- already lets a device that signs in with the account name and main password
-- join on first contact (core/src/manifest.rs, `first_contact`), so the proof
-- was never needed. The column was never used and is removed; the "New device
-- added" notice is computed on the devices themselves.

ALTER TABLE device_enrolments DROP CONSTRAINT IF EXISTS device_enrolments_proof_size;
ALTER TABLE device_enrolments DROP COLUMN IF EXISTS proof;
