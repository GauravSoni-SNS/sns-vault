-- Fix to 011: a person joining an organisation (accepting an invitation) must
-- be able to see the membership row they are adding — INSERT ... ON CONFLICT
-- checks the row against the read policy too, and they are not a member yet.
-- Seeing one's own memberships reveals nothing about anyone else.

BEGIN;

DROP POLICY IF EXISTS member_rows ON org_members;
CREATE POLICY member_rows ON org_members
  USING (org_id IN (SELECT app_org_ids()) OR user_id = app_user_id())
  WITH CHECK (org_id IN (SELECT app_org_ids()) OR user_id = app_user_id());

COMMIT;
