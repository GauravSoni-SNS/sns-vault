-- Row-level security: the database itself refuses one account's rows to another.
--
-- Every vault query in the API is already scoped by the signed-in account
-- (routes.js `ownVault`, tested by AT-46). This adds a second, independent
-- wall underneath it: the application role can see and change only rows that
-- belong to the account named in the per-request setting `app.user_id`. A bug
-- that forgets a WHERE clause, or SQL that somehow reaches the database, now
-- finds nothing that isn't the caller's.
--
-- The API sets `app.user_id` on the connection it pins for an authenticated
-- request (db.js) and clears it before the connection goes back to the pool.
-- With no setting, the application role sees no vault data at all.
--
-- The table owner (migrations, operator scripts) is not subject to these
-- policies; the application role never owns anything (Part XI §4).
--
-- Not covered, deliberately: tables read before anyone is signed in — users,
-- sessions, challenges, account keys, rate limits — and the pairing, enrolment
-- and relay tables, which hold only public keys and sealed blobs and must be
-- reachable by a guardian that has no session yet.

BEGIN;

CREATE OR REPLACE FUNCTION app_user_id() RETURNS uuid
  LANGUAGE sql STABLE
  AS $$ SELECT NULLIF(current_setting('app.user_id', true), '')::uuid $$;

-- Rows owned directly by an account.
ALTER TABLE vaults ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS own_rows ON vaults;
CREATE POLICY own_rows ON vaults
  USING (user_id = app_user_id())
  WITH CHECK (user_id = app_user_id());

ALTER TABLE devices ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS own_rows ON devices;
CREATE POLICY own_rows ON devices
  USING (user_id = app_user_id())
  WITH CHECK (user_id = app_user_id());

-- Rows owned through the account's vault. The sub-select is itself filtered by
-- the policy on vaults, so it can only ever name the caller's own vault.
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY[
    'vault_records', 'vault_files', 'vault_file_chunks', 'sync_operations', 'vault_cursor',
    'vault_manifests', 'vault_manifest_head', 'device_attestations'
  ] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('DROP POLICY IF EXISTS own_rows ON %I', t);
    EXECUTE format(
      'CREATE POLICY own_rows ON %I USING (vault_id IN (SELECT id FROM vaults)) WITH CHECK (vault_id IN (SELECT id FROM vaults))',
      t
    );
  END LOOP;
END $$;

COMMIT;
