-- Organisations (docs/ORGANIZATIONS_PLAN.md, layer 1).
--
-- One system, many organisations: a firm, its people, their roles, its plan,
-- invitations, and an append-only activity log. Nothing here is vault content —
-- shared vaults (layer 2) hold only locked data, like personal vaults.

BEGIN;

CREATE TABLE organizations (
  id              uuid PRIMARY KEY,
  name            text NOT NULL CHECK (char_length(name) BETWEEN 2 AND 100),
  plan            text NOT NULL DEFAULT 'basic' CHECK (plan IN ('basic', 'standard', 'pro')),
  plan_changed_at timestamptz NOT NULL DEFAULT now(),
  created_by      uuid NOT NULL REFERENCES users(id),
  created_at      timestamptz NOT NULL DEFAULT now(),
  deleted_at      timestamptz
);

CREATE TABLE org_members (
  org_id      uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role        text NOT NULL CHECK (role IN ('owner', 'admin', 'member')),
  status      text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
  joined_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (org_id, user_id)
);
CREATE INDEX ON org_members (user_id);

-- An invitation is for one email, carries a role, and is used once. Only the
-- hash of its link token is kept.
CREATE TABLE org_invites (
  id          uuid PRIMARY KEY,
  org_id      uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  -- Shown to the person invited, who cannot read `organizations` before joining.
  org_name    text NOT NULL,
  email       text NOT NULL CHECK (email = lower(email) AND char_length(email) BETWEEN 3 AND 64),
  role        text NOT NULL CHECK (role IN ('admin', 'member')),
  token_hash  bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
  invited_by  uuid NOT NULL REFERENCES users(id),
  created_at  timestamptz NOT NULL DEFAULT now(),
  expires_at  timestamptz NOT NULL,
  accepted_at timestamptz,
  accepted_by uuid REFERENCES users(id),
  revoked_at  timestamptz
);
CREATE INDEX ON org_invites (org_id);
-- At most one open invitation per email per organisation.
CREATE UNIQUE INDEX org_invites_one_open ON org_invites (org_id, email)
  WHERE accepted_at IS NULL AND revoked_at IS NULL;

-- What happened in the organisation: who did what to whom. Fixed vocabulary
-- (enforced in the API); no vault content, ever.
CREATE TABLE org_audit (
  id          uuid PRIMARY KEY,
  org_id      uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  actor_id    uuid REFERENCES users(id) ON DELETE SET NULL,
  event       text NOT NULL,
  target_id   uuid REFERENCES users(id) ON DELETE SET NULL,
  detail      text CHECK (char_length(detail) <= 100),
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ON org_audit (org_id, created_at DESC);

-- ---------------------------------------------------------------- row-level security
--
-- A signed-in account sees only the organisations it belongs to. The membership
-- lookup runs as the function's owner so the policies on org_members do not
-- recurse into themselves.

CREATE OR REPLACE FUNCTION app_org_ids() RETURNS SETOF uuid
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public
  AS $$ SELECT org_id FROM org_members WHERE user_id = app_user_id() $$;

ALTER TABLE organizations ENABLE ROW LEVEL SECURITY;
CREATE POLICY member_read ON organizations FOR SELECT USING (id IN (SELECT app_org_ids()));
CREATE POLICY member_update ON organizations FOR UPDATE USING (id IN (SELECT app_org_ids()));
-- Created before its first member exists: the creator's own row only.
CREATE POLICY creator_insert ON organizations FOR INSERT WITH CHECK (created_by = app_user_id());

ALTER TABLE org_members ENABLE ROW LEVEL SECURITY;
CREATE POLICY member_rows ON org_members
  USING (org_id IN (SELECT app_org_ids()))
  -- Joining (creating an organisation, accepting an invitation) adds one's own row.
  WITH CHECK (org_id IN (SELECT app_org_ids()) OR user_id = app_user_id());

ALTER TABLE org_audit ENABLE ROW LEVEL SECURITY;
CREATE POLICY member_rows ON org_audit
  USING (org_id IN (SELECT app_org_ids()))
  WITH CHECK (org_id IN (SELECT app_org_ids()));

-- Seats in use and the plan, for an organisation the caller may not belong to
-- yet (accepting an invitation must check the limit). Numbers only.
CREATE OR REPLACE FUNCTION org_seat_info(target uuid) RETURNS TABLE (plan text, used integer, deleted boolean)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public
  AS $$
    SELECT o.plan,
           ((SELECT count(*) FROM org_members m WHERE m.org_id = o.id)
            + (SELECT count(*) FROM org_invites i
                WHERE i.org_id = o.id AND i.accepted_at IS NULL AND i.revoked_at IS NULL AND i.expires_at > now()))::integer,
           o.deleted_at IS NOT NULL
      FROM organizations o WHERE o.id = target
  $$;

-- org_invites is reached by its link token before the person is a member (the
-- token is the capability), so it is not under row-level security; every query
-- on it is scoped by organisation or by token hash in the API.

COMMIT;
