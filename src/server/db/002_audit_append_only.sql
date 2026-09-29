-- Fix: append-only audit events must not be enforced with rewrite RULEs.
--
-- `DO INSTEAD NOTHING` silently swallows the DELETE that a foreign-key CASCADE
-- issues, and PostgreSQL then reports
--   "referential integrity query on users ... gave unexpected result".
-- Deleting an account was therefore impossible — found by the L5 test suite.
--
-- Append-only is a privilege question, so it is enforced with privileges: the
-- application role is granted INSERT and SELECT and nothing else (see
-- scripts/migrate.mjs). The owner retains full rights so that cascades and
-- retention pruning still work.

BEGIN;

DROP RULE IF EXISTS audit_no_update ON audit_events;
DROP RULE IF EXISTS audit_no_delete ON audit_events;

COMMIT;
