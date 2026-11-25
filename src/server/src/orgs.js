// Organisations: people, roles, plans and invitations
// (docs/ORGANIZATIONS_PLAN.md, layer 1).
//
// Nothing here touches vault content. Who may do what:
//   owner  — everything, including the plan, deleting, naming admins
//   admin  — invite, suspend, remove members; read the activity log
//   member — belong; use what is shared with them (layer 2)
// At least one active owner always remains.

import { createHash, randomBytes, randomUUID } from "node:crypto";
import { z } from "zod";
import { normalizeLabel } from "./accountkey.js";
import { config } from "./config.js";
import { many, one, query, tx } from "./db.js";
import { accountBucket, consume } from "./ratelimit.js";

const uuid = z.string().uuid();
const PLANS = ["basic", "standard", "pro"];
export const RANK = { member: 1, admin: 2, owner: 3 };

/** The activity log's whole vocabulary. Anything else is a programming error. */
export const ORG_EVENTS = new Set([
  "org.created",
  "org.renamed",
  "org.plan_changed",
  "org.deleted",
  "member.invited",
  "invite.revoked",
  "member.joined",
  "member.role_changed",
  "member.suspended",
  "member.reactivated",
  "member.removed",
  "member.left",
  "shared.created",
  "shared.granted",
  "shared.revoked",
  "shared.rotated",
  "shared.deleted",
]);

const fail = (statusCode, message, extra = {}) => Object.assign(new Error(message), { statusCode, ...extra });
const notFound = () => fail(404, "not found");
const hashToken = (token) => createHash("sha256").update(token, "utf8").digest();
const seatLimit = (plan) => config.plans[plan]?.seats ?? null;

export async function logEvent(client, orgId, actorId, event, targetId = null, detail = null) {
  if (!ORG_EVENTS.has(event)) throw new Error(`unknown organisation event ${event}`);
  await client.query(
    `INSERT INTO org_audit (id, org_id, actor_id, event, target_id, detail) VALUES ($1, $2, $3, $4, $5, $6)`,
    [randomUUID(), orgId, actorId, event, targetId, detail],
  );
}

/** The caller's membership, or 404 — "not a member" and "no such organisation" look the same. */
export async function membership(orgId, userId) {
  const row = await one(
    `SELECT o.id, o.name, o.plan, o.created_at, m.role, m.status
       FROM organizations o JOIN org_members m ON m.org_id = o.id
      WHERE o.id = $1 AND m.user_id = $2 AND o.deleted_at IS NULL`,
    [orgId, userId],
  );
  if (!row || row.status !== "active") throw notFound();
  return row;
}

export async function requireRole(orgId, userId, least) {
  const m = await membership(orgId, userId);
  if (RANK[m.role] < RANK[least]) throw fail(403, `only an ${least === "owner" ? "owner" : "admin"} can do that`);
  return m;
}

async function seatInfo(client, orgId) {
  const r = (await client.query(`SELECT plan, used, deleted FROM org_seat_info($1)`, [orgId])).rows[0];
  if (!r || r.deleted) throw notFound();
  return { plan: r.plan, used: Number(r.used), limit: seatLimit(r.plan) };
}

function assertSeat(info, adding = 1) {
  if (info.limit !== null && info.used + adding > info.limit) {
    throw fail(402, `your ${info.plan} plan allows ${info.limit} people — upgrade to add more`, { code: "seat_limit" });
  }
}

/** Never leave an organisation without an active owner. */
async function assertOwnerRemains(client, orgId, exceptUserId) {
  const r = await client.query(
    `SELECT count(*)::int n FROM org_members WHERE org_id = $1 AND role = 'owner' AND status = 'active' AND user_id <> $2`,
    [orgId, exceptUserId],
  );
  if (r.rows[0].n === 0) throw fail(409, "an organisation needs at least one owner — make someone else an owner first");
}

const orgOut = (o, used) => ({
  id: o.id,
  name: o.name,
  plan: o.plan,
  seats: { used, limit: seatLimit(o.plan) },
  role: o.role,
  createdAt: o.created_at,
});

export async function registerOrgRoutes(app, { requireAuth }) {
  // ---------------------------------------------------------------- organisations

  app.post("/v1/orgs", async (req) => {
    const { userId } = await requireAuth(req);
    const { name } = z.object({ name: z.string().trim().min(2).max(100) }).parse(req.body);
    if (!(await consume(accountBucket("org_create", userId), 5, 5 / 86400))) throw fail(429, "too many organisations created today");
    const id = randomUUID();
    await tx(async (client) => {
      await client.query(`INSERT INTO organizations (id, name, created_by) VALUES ($1, $2, $3)`, [id, name, userId]);
      await client.query(`INSERT INTO org_members (org_id, user_id, role) VALUES ($1, $2, 'owner')`, [id, userId]);
      await logEvent(client, id, userId, "org.created", null, "basic");
    });
    return orgOut({ id, name, plan: "basic", role: "owner", created_at: new Date() }, 1);
  });

  app.get("/v1/orgs", async (req) => {
    const { userId } = await requireAuth(req);
    const rows = await many(
      `SELECT o.id, o.name, o.plan, o.created_at, m.role
         FROM organizations o JOIN org_members m ON m.org_id = o.id
        WHERE m.user_id = $1 AND m.status = 'active' AND o.deleted_at IS NULL
        ORDER BY o.name`,
      [userId],
    );
    const out = [];
    for (const o of rows) out.push(orgOut(o, (await seatInfo({ query }, o.id)).used));
    return { orgs: out };
  });

  app.get("/v1/orgs/:id", async (req) => {
    const { userId } = await requireAuth(req);
    const { id } = z.object({ id: uuid }).parse(req.params);
    const m = await membership(id, userId);
    const members = await many(
      `SELECT m.user_id, m.role, m.status, m.joined_at,
              (SELECT label FROM account_keys k WHERE k.user_id = m.user_id ORDER BY created_at LIMIT 1) AS email
         FROM org_members m WHERE m.org_id = $1
        ORDER BY CASE m.role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 ELSE 2 END, email`,
      [id],
    );
    const isAdmin = RANK[m.role] >= RANK.admin;
    const invites = isAdmin
      ? await many(
          `SELECT id, email, role, created_at, expires_at FROM org_invites
            WHERE org_id = $1 AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > now()
            ORDER BY created_at DESC`,
          [id],
        )
      : [];
    return {
      ...orgOut(m, (await seatInfo({ query }, id)).used),
      members: members.map((r) => ({ userId: r.user_id, email: r.email, role: r.role, status: r.status, joinedAt: r.joined_at, you: r.user_id === userId })),
      invites: invites.map((i) => ({ id: i.id, email: i.email, role: i.role, createdAt: i.created_at, expiresAt: i.expires_at })),
    };
  });

  app.patch("/v1/orgs/:id", async (req) => {
    const { userId } = await requireAuth(req);
    const { id } = z.object({ id: uuid }).parse(req.params);
    const { name } = z.object({ name: z.string().trim().min(2).max(100) }).parse(req.body);
    await requireRole(id, userId, "admin");
    await tx(async (client) => {
      await client.query(`UPDATE organizations SET name = $2 WHERE id = $1`, [id, name]);
      await logEvent(client, id, userId, "org.renamed");
    });
    return { ok: true };
  });

  app.delete("/v1/orgs/:id", async (req) => {
    const { userId } = await requireAuth(req);
    const { id } = z.object({ id: uuid }).parse(req.params);
    await requireRole(id, userId, "owner");
    await tx(async (client) => {
      await logEvent(client, id, userId, "org.deleted");
      await client.query(`UPDATE organizations SET deleted_at = now() WHERE id = $1`, [id]);
      await client.query(`UPDATE org_invites SET revoked_at = now() WHERE org_id = $1 AND accepted_at IS NULL AND revoked_at IS NULL`, [id]);
    });
    return { ok: true };
  });

  // ---------------------------------------------------------------- plan

  app.post("/v1/orgs/:id/plan", async (req) => {
    const { userId } = await requireAuth(req);
    const { id } = z.object({ id: uuid }).parse(req.params);
    const { plan } = z.object({ plan: z.enum(PLANS) }).parse(req.body);
    const m = await requireRole(id, userId, "owner");
    if (plan === m.plan) return { ok: true, plan };
    if (config.plans[plan].paid && config.billing.enforced) {
      throw fail(402, "paid plans are switched on through billing, which is not connected yet", { code: "payment_required" });
    }
    await tx(async (client) => {
      const info = await seatInfo(client, id);
      const limit = seatLimit(plan);
      if (limit !== null && info.used > limit) {
        throw fail(409, `${info.used} people hold seats; the ${plan} plan allows ${limit}. Remove people or withdraw invitations first.`);
      }
      await client.query(`UPDATE organizations SET plan = $2, plan_changed_at = now() WHERE id = $1`, [id, plan]);
      await logEvent(client, id, userId, "org.plan_changed", null, `${m.plan}->${plan}`);
    });
    return { ok: true, plan };
  });

  // ---------------------------------------------------------------- invitations

  app.post("/v1/orgs/:id/invites", async (req) => {
    const { userId } = await requireAuth(req);
    const { id } = z.object({ id: uuid }).parse(req.params);
    const body = z.object({ email: z.string(), role: z.enum(["admin", "member"]).default("member") }).parse(req.body);
    const email = normalizeLabel(body.email);
    const m = await requireRole(id, userId, "admin");
    // Only an owner may hand out admin rights.
    if (body.role === "admin" && m.role !== "owner") throw fail(403, "only an owner can invite an admin");
    if (!(await consume(accountBucket("org_invite", userId), 100, 100 / 86400))) throw fail(429, "too many invitations today");
    const token = randomBytes(32).toString("base64url");
    const inviteId = randomUUID();
    await tx(async (client) => {
      const already = await client.query(
        `SELECT 1 FROM org_members m JOIN account_keys k ON k.user_id = m.user_id WHERE m.org_id = $1 AND k.label = $2`,
        [id, email],
      );
      if (already.rowCount > 0) throw fail(409, "that person is already in the organisation");
      assertSeat(await seatInfo(client, id));
      try {
        await client.query(
          `INSERT INTO org_invites (id, org_id, org_name, email, role, token_hash, invited_by, expires_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, now() + ($8 || ' milliseconds')::interval)`,
          [inviteId, id, m.name, email, body.role, hashToken(token), userId, String(config.inviteTtlMs)],
        );
      } catch (e) {
        if (e.code === "23505") throw fail(409, "that email already has an open invitation — withdraw it to send a new one");
        throw e;
      }
      await logEvent(client, id, userId, "member.invited", null, body.role);
    });
    // The link token is shown once, to the admin who hands it over. Only its hash is kept.
    return { id: inviteId, email, role: body.role, token };
  });

  app.delete("/v1/orgs/:id/invites/:inviteId", async (req) => {
    const { userId } = await requireAuth(req);
    const { id, inviteId } = z.object({ id: uuid, inviteId: uuid }).parse(req.params);
    await requireRole(id, userId, "admin");
    await tx(async (client) => {
      const r = await client.query(
        `UPDATE org_invites SET revoked_at = now() WHERE id = $1 AND org_id = $2 AND accepted_at IS NULL AND revoked_at IS NULL`,
        [inviteId, id],
      );
      if (r.rowCount === 0) throw notFound();
      await logEvent(client, id, userId, "invite.revoked");
    });
    return { ok: true };
  });

  /** What an invitation link is for, so the person can decide. Signed in, so it can say whether it is theirs. */
  app.post("/v1/invites/preview", async (req) => {
    const { userId } = await requireAuth(req);
    const { token } = z.object({ token: z.string().min(20).max(100) }).parse(req.body);
    const inv = await one(
      `SELECT org_id, org_name, email, role, expires_at, accepted_at, revoked_at FROM org_invites WHERE token_hash = $1`,
      [hashToken(token)],
    );
    if (!inv || inv.revoked_at || inv.accepted_at || new Date(inv.expires_at) < new Date()) throw fail(410, "this invitation is no longer valid");
    const mine = await one(`SELECT 1 AS ok FROM account_keys WHERE user_id = $1 AND label = $2`, [userId, inv.email]);
    return { orgName: inv.org_name, role: inv.role, email: inv.email, forYou: Boolean(mine) };
  });

  app.post("/v1/invites/accept", async (req) => {
    const { userId } = await requireAuth(req);
    const { token } = z.object({ token: z.string().min(20).max(100) }).parse(req.body);
    if (!(await consume(accountBucket("org_accept", userId), 20, 20 / 3600))) throw fail(429, "too many attempts");
    const orgId = await tx(async (client) => {
      const inv = (
        await client.query(
          `SELECT id, org_id, email, role, expires_at, accepted_at, revoked_at FROM org_invites WHERE token_hash = $1 FOR UPDATE`,
          [hashToken(token)],
        )
      ).rows[0];
      if (!inv || inv.revoked_at || inv.accepted_at || new Date(inv.expires_at) < new Date()) throw fail(410, "this invitation is no longer valid");
      // The invitation is for one email: only the account signed in with it may use it.
      const mine = await client.query(`SELECT 1 FROM account_keys WHERE user_id = $1 AND label = $2`, [userId, inv.email]);
      if (mine.rowCount === 0) throw fail(403, `this invitation is for ${inv.email} — sign in with that email to accept it`);
      // Its own open invitation already holds the seat it is about to take.
      const info = await seatInfo(client, inv.org_id);
      assertSeat({ ...info, used: info.used - 1 });
      await client.query(`UPDATE org_invites SET accepted_at = now(), accepted_by = $2 WHERE id = $1`, [inv.id, userId]);
      await client.query(
        `INSERT INTO org_members (org_id, user_id, role) VALUES ($1, $2, $3) ON CONFLICT (org_id, user_id) DO NOTHING`,
        [inv.org_id, userId, inv.role],
      );
      await logEvent(client, inv.org_id, userId, "member.joined", userId, inv.role);
      return inv.org_id;
    });
    return { ok: true, orgId };
  });

  // ---------------------------------------------------------------- members

  app.patch("/v1/orgs/:id/members/:userId", async (req) => {
    const { userId } = await requireAuth(req);
    const { id, userId: target } = z.object({ id: uuid, userId: uuid }).parse(req.params);
    const body = z
      .object({ role: z.enum(["owner", "admin", "member"]).optional(), status: z.enum(["active", "suspended"]).optional() })
      .refine((b) => b.role || b.status, "nothing to change")
      .parse(req.body);
    const me = await requireRole(id, userId, "admin");
    await tx(async (client) => {
      const t = (await client.query(`SELECT role, status FROM org_members WHERE org_id = $1 AND user_id = $2 FOR UPDATE`, [id, target])).rows[0];
      if (!t) throw notFound();
      // Admins manage members; only owners manage admins and owners, or make them.
      if (me.role !== "owner" && (t.role !== "member" || (body.role && body.role !== "member"))) {
        throw fail(403, "only an owner can change an admin or an owner");
      }
      if (target === userId && body.status === "suspended") throw fail(409, "you can't suspend yourself");
      if (t.role === "owner" && ((body.role && body.role !== "owner") || body.status === "suspended")) {
        await assertOwnerRemains(client, id, target);
      }
      if (body.role && body.role !== t.role) {
        await client.query(`UPDATE org_members SET role = $3 WHERE org_id = $1 AND user_id = $2`, [id, target, body.role]);
        await logEvent(client, id, userId, "member.role_changed", target, `${t.role}->${body.role}`);
      }
      if (body.status && body.status !== t.status) {
        await client.query(`UPDATE org_members SET status = $3 WHERE org_id = $1 AND user_id = $2`, [id, target, body.status]);
        await logEvent(client, id, userId, body.status === "suspended" ? "member.suspended" : "member.reactivated", target);
      }
    });
    return { ok: true };
  });

  app.delete("/v1/orgs/:id/members/:userId", async (req) => {
    const { userId } = await requireAuth(req);
    const { id, userId: target } = z.object({ id: uuid, userId: uuid }).parse(req.params);
    const leaving = target === userId;
    const me = leaving ? await membership(id, userId) : await requireRole(id, userId, "admin");
    await tx(async (client) => {
      const t = (await client.query(`SELECT role FROM org_members WHERE org_id = $1 AND user_id = $2 FOR UPDATE`, [id, target])).rows[0];
      if (!t) throw notFound();
      if (!leaving && me.role !== "owner" && t.role !== "member") throw fail(403, "only an owner can remove an admin or an owner");
      if (t.role === "owner") await assertOwnerRemains(client, id, target);
      await logEvent(client, id, userId, leaving ? "member.left" : "member.removed", target);
      // Their copies of every shared vault key in this organisation go too, and
      // those vaults are marked for a key change (what they held still opens
      // what was saved before; nothing saved after the change).
      const lost = await client.query(
        `DELETE FROM shared_vault_grants WHERE user_id = $2 AND shared_id IN (SELECT id FROM shared_vaults WHERE org_id = $1) RETURNING shared_id`,
        [id, target],
      );
      const ids = [...new Set(lost.rows.map((r) => r.shared_id))];
      if (ids.length) await client.query(`UPDATE shared_vaults SET rotation_due = true WHERE id = ANY($1::uuid[])`, [ids]);
      await client.query(`DELETE FROM org_members WHERE org_id = $1 AND user_id = $2`, [id, target]);
    });
    return { ok: true };
  });

  // ---------------------------------------------------------------- activity log

  app.get("/v1/orgs/:id/audit", async (req) => {
    const { userId } = await requireAuth(req);
    const { id } = z.object({ id: uuid }).parse(req.params);
    const { before } = z.object({ before: z.string().datetime().optional() }).parse(req.query);
    await requireRole(id, userId, "admin");
    const rows = await many(
      `SELECT a.event, a.detail, a.created_at,
              (SELECT label FROM account_keys k WHERE k.user_id = a.actor_id ORDER BY created_at LIMIT 1) AS actor,
              (SELECT label FROM account_keys k WHERE k.user_id = a.target_id ORDER BY created_at LIMIT 1) AS target
         FROM org_audit a
        WHERE a.org_id = $1 AND ($2::timestamptz IS NULL OR a.created_at < $2)
        ORDER BY a.created_at DESC LIMIT 100`,
      [id, before ?? null],
    );
    return { events: rows.map((r) => ({ event: r.event, detail: r.detail, actor: r.actor, target: r.target, at: r.created_at })) };
  });
}
