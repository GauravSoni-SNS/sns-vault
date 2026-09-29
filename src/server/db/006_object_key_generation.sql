-- L7: objects rewritten by a vault-key rotation (Part V §4).
--
-- A rotation re-encrypts every record and rewraps every document's key under
-- the new generation, and keeps each object's revision — a rotation is not an
-- edit, and a document's revision is bound into every chunk's AAD, so changing
-- it would mean re-encrypting the whole body. Ordering objects by revision
-- alone therefore could not tell the rotated copy from the one it replaces:
-- the server refused it as stale, and every other device kept the copy sealed
-- under a key that no longer exists.
--
-- Objects are now ordered by (revision, key_generation). The client states the
-- generation it wrote under; the value is a hint for ordering only — the AAD
-- inside the envelope binds the real generation, and a copy that lies about it
-- fails to decrypt on every device.

BEGIN;

ALTER TABLE vault_records ADD COLUMN IF NOT EXISTS key_generation integer NOT NULL DEFAULT 1;
ALTER TABLE vault_files   ADD COLUMN IF NOT EXISTS key_generation integer NOT NULL DEFAULT 1;

ALTER TABLE vault_records DROP CONSTRAINT IF EXISTS vault_records_key_generation_positive;
ALTER TABLE vault_records ADD CONSTRAINT vault_records_key_generation_positive CHECK (key_generation >= 1);
ALTER TABLE vault_files DROP CONSTRAINT IF EXISTS vault_files_key_generation_positive;
ALTER TABLE vault_files ADD CONSTRAINT vault_files_key_generation_positive CHECK (key_generation >= 1);

COMMIT;
