// Shared vaults (docs/ORGANIZATIONS_PLAN.md, layer 2).
//
// The server keeps who has access and the locked data; it cannot open any of
// it. Access to a shared vault = a grant (its key sealed to the person's sharing
// key) for the current key generation, plus being an active member of its
// organisation. Grants are made by a member who holds the key — never by the
// server, never by an admin who was not given one.

import { z } from "zod";
import { many, one, tx } from "./db.js";
import { logEvent, membership, RANK } from "./orgs.js";

const uuid = z.string().uuid();
const b64 = z.string().max(16 * 1024 * 1024).regex(/^[A-Za-z0-9+/=_-]*$/, "expected base64");
const toBuf = (s) => Buffer.from(s, "base64");
const toB64 = (b) => Buffer.from(b).toString("base64");
const fail = (statusCode, message) => Object.assign(new Error(message), { statusCode });
const notFound = () => fail(404, "not found");
const generation = z.number().int().min(1).max(65535);

/** The shared vault, if it exists, is not deleted, and the caller is an active member of its organisation. */
async function sharedVault(id, userId) {
  const v = await one(`SELECT * FROM shared_vaults WHERE id = $1 AND deleted_at IS NULL`, [id]);
  if (!v) throw notFound();
  const m = await membership(v.org_id, userId).catch(() => null);
  if (!m) throw notFound();
  return { v, m };
}

/** The caller's grant for the current generation — what "has access" means. */
async function myAccess(id, userId) {
  const { v, m } = await sharedVault(id, userId);
  const g = await one(`SELECT can_manage FROM shared_vault_grants WHERE shared_id = $1 AND user_id = $2 AND generation = $3`, [
    id,
    userId,
    v.key_generation,
  ]);
  if (!g) throw notFound();
  return { v, m, canManage: g.can_manage };
}

async function requireManage(id, userId) {
  const a = await myAccess(id, userId);
  if (!a.canManage) throw fail(403, "only someone who manages this shared vault can do that");
  return a;
}

export async function registerSharedRoutes(app, { requireAuth }) {
  // ---------------------------------------------------------------- sharing keys

  app.put("/v1/sharing-key", async (req) => {
    const { userId } = await requireAuth(req);
    const { publicKey } = z.object({ publicKey: b64 }).parse(req.body);
    const key = toBuf(publicKey);
    if (key.length !== 32) throw fail(400, "a sharing key is 32 bytes");
    await one(
      `INSERT INTO user_sharing_keys (user_id, public_key) VALUES ($1, $2)
       ON CONFLICT (user_id) DO UPDATE SET public_key = EXCLUDED.public_key, updated_at = now()
       RETURNING user_id`,
      [userId, key],
    );
    return { ok: true };
  });

  /** Co-members' sharing keys, to grant access to them. Active members only. */
  app.get("/v1/orgs/:id/sharing-keys", async (req) => {
    const { userId } = await requireAuth(req);
    const { id } = z.object({ id: uuid }).parse(req.params);
    await membership(id, userId);
    const rows = await many(
      `SELECT m.user_id, k.public_key,
              (SELECT label FROM account_keys a WHERE a.user_id = m.user_id ORDER BY created_at LIMIT 1) AS email
         FROM org_members m LEFT JOIN user_sharing_keys k ON k.user_id = m.user_id
        WHERE m.org_id = $1 AND m.status = 'active'
        ORDER BY email`,
      [id],
    );
    return { people: rows.map((r) => ({ userId: r.user_id, email: r.email, publicKey: r.public_key ? toB64(r.public_key) : null })) };
  });

  // ---------------------------------------------------------------- shared vaults

  app.post("/v1/orgs/:id/shared", async (req) => {
    const { userId } = await requireAuth(req);
    const { id: orgId } = z.object({ id: uuid }).parse(req.params);
    const body = z.object({ id: uuid, nameSealed: b64, grant: b64 }).parse(req.body);
    const m = await membership(orgId, userId);
    if (RANK[m.role] < RANK.admin) throw fail(403, "only an admin or owner can create a shared vault");
    await tx(async (client) => {
      await client.query(
        `INSERT INTO shared_vaults (id, org_id, name_sealed, name_generation, key_generation, created_by) VALUES ($1, $2, $3, 1, 1, $4)`,
        [body.id, orgId, toBuf(body.nameSealed), userId],
      );
      await client.query(
        `INSERT INTO shared_vault_grants (shared_id, user_id, generation, grant_box, can_manage, granted_by) VALUES ($1, $2, 1, $3, true, $2)`,
        [body.id, userId, toBuf(body.grant)],
      );
      await logEvent(client, orgId, userId, "shared.created");
    });
    return { ok: true, id: body.id };
  });

  /** Shared vaults this person can open, across their organisations, with their own grants. */
  app.get("/v1/shared", async (req) => {
    const { userId } = await requireAuth(req);
    const rows = await many(
      `SELECT v.id, v.org_id, o.name AS org_name, v.name_sealed, v.name_generation, v.key_generation, v.rotation_due, v.item_seq,
              (SELECT can_manage FROM shared_vault_grants c WHERE c.shared_id = v.id AND c.user_id = $1 AND c.generation = v.key_generation) AS can_manage
         FROM shared_vaults v
         JOIN organizations o ON o.id = v.org_id AND o.deleted_at IS NULL
         JOIN org_members m ON m.org_id = v.org_id AND m.user_id = $1 AND m.status = 'active'
        WHERE v.deleted_at IS NULL
          AND EXISTS (SELECT 1 FROM shared_vault_grants g WHERE g.shared_id = v.id AND g.user_id = $1 AND g.generation = v.key_generation)
        ORDER BY o.name, v.created_at`,
      [userId],
    );
    const out = [];
    for (const r of rows) {
      const grants = await many(`SELECT generation, grant_box FROM shared_vault_grants WHERE shared_id = $1 AND user_id = $2 ORDER BY generation`, [r.id, userId]);
      out.push({
        id: r.id,
        orgId: r.org_id,
        orgName: r.org_name,
        nameSealed: toB64(r.name_sealed),
        nameGeneration: r.name_generation,
        keyGeneration: r.key_generation,
        rotationDue: r.rotation_due,
        canManage: Boolean(r.can_manage),
        seq: Number(r.item_seq),
        grants: grants.map((g) => ({ generation: g.generation, grant: toB64(g.grant_box) })),
      });
    }
    return { shared: out };
  });

  app.delete("/v1/shared/:id", async (req) => {
    const { userId } = await requireAuth(req);
    const { id } = z.object({ id: uuid }).parse(req.params);
    const { v } = await requireManage(id, userId);
    await tx(async (client) => {
      await client.query(`UPDATE shared_vaults SET deleted_at = now() WHERE id = $1`, [id]);
      await client.query(`DELETE FROM shared_vault_grants WHERE shared_id = $1`, [id]);
      await logEvent(client, v.org_id, userId, "shared.deleted");
    });
    return { ok: true };
  });

  // ---------------------------------------------------------------- who has access

  app.get("/v1/shared/:id/members", async (req) => {
    const { userId } = await requireAuth(req);
    const { id } = z.object({ id: uuid }).parse(req.params);
    const { v } = await myAccess(id, userId);
    const rows = await many(
      `SELECT g.user_id, g.can_manage,
              (SELECT label FROM account_keys a WHERE a.user_id = g.user_id ORDER BY created_at LIMIT 1) AS email
         FROM shared_vault_grants g WHERE g.shared_id = $1 AND g.generation = $2 ORDER BY email`,
      [id, v.key_generation],
    );
    return { members: rows.map((r) => ({ userId: r.user_id, email: r.email, canManage: r.can_manage, you: r.user_id === userId })), rotationDue: v.rotation_due };
  });

  app.post("/v1/shared/:id/members", async (req) => {
    const { userId } = await requireAuth(req);
    const { id } = z.object({ id: uuid }).parse(req.params);
    const body = z.object({ userId: uuid, generation, grant: b64, canManage: z.boolean().default(false) }).parse(req.body);
    const { v } = await requireManage(id, userId);
    if (body.generation !== v.key_generation) throw fail(409, "the shared vault's key changed — reload and try again");
    // Only active members of the same organisation, who have a sharing key.
    const target = await one(`SELECT 1 AS ok FROM org_members WHERE org_id = $1 AND user_id = $2 AND status = 'active'`, [v.org_id, body.userId]);
    if (!target) throw fail(403, "that person is not an active member of this organisation");
    await tx(async (client) => {
      await client.query(
        `INSERT INTO shared_vault_grants (shared_id, user_id, generation, grant_box, can_manage, granted_by) VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (shared_id, user_id, generation) DO UPDATE SET grant_box = EXCLUDED.grant_box, can_manage = EXCLUDED.can_manage, granted_by = EXCLUDED.granted_by`,
        [id, body.userId, body.generation, toBuf(body.grant), body.canManage, userId],
      );
      await logEvent(client, v.org_id, userId, "shared.granted", body.userId, body.canManage ? "manage" : "use");
    });
    return { ok: true };
  });

  /** Take someone's access away (or leave). The key should be changed next: `rotationDue` says so. */
  app.delete("/v1/shared/:id/members/:userId", async (req) => {
    const { userId } = await requireAuth(req);
    const { id, userId: target } = z.object({ id: uuid, userId: uuid }).parse(req.params);
    const leaving = target === userId;
    const { v } = leaving ? await myAccess(id, userId) : await requireManage(id, userId);
    await tx(async (client) => {
      const managers = await client.query(
        `SELECT count(*)::int n FROM shared_vault_grants WHERE shared_id = $1 AND generation = $2 AND can_manage AND user_id <> $3`,
        [id, v.key_generation, target],
      );
      if (managers.rows[0].n === 0) throw fail(409, "a shared vault needs someone to manage it — give someone else that first");
      const r = await client.query(`DELETE FROM shared_vault_grants WHERE shared_id = $1 AND user_id = $2`, [id, target]);
      if (r.rowCount === 0) throw notFound();
      await client.query(`UPDATE shared_vaults SET rotation_due = true WHERE id = $1`, [id]);
      await logEvent(client, v.org_id, userId, "shared.revoked", target);
    });
    return { ok: true };
  });

  /**
   * A new key generation: the name and every item re-sealed under it, and the
   * new key granted to whoever keeps access — all in one transaction. Whoever
   * is not given a new grant loses access.
   */
  app.post("/v1/shared/:id/rotate", async (req) => {
    const { userId } = await requireAuth(req);
    const { id } = z.object({ id: uuid }).parse(req.params);
    const body = z
      .object({
        generation,
        nameSealed: b64,
        grants: z.array(z.object({ userId: uuid, grant: b64, canManage: z.boolean() })).min(1).max(1000),
        items: z.array(z.object({ id: uuid, revision: z.number().int().min(1), envelope: b64 })).max(5000),
      })
      .parse(req.body);
    const { v } = await requireManage(id, userId);
    if (body.generation !== v.key_generation + 1) throw fail(409, "the shared vault's key changed — reload and try again");
    if (!body.grants.some((g) => g.userId === userId && g.canManage)) throw fail(400, "keep your own access when changing the key");
    await tx(async (client) => {
      const current = await client.query(`SELECT user_id FROM shared_vault_grants WHERE shared_id = $1 AND generation = $2`, [id, v.key_generation]);
      const allowed = new Set(current.rows.map((r) => r.user_id));
      for (const g of body.grants) {
        // A key change never adds anyone: grants go to people who already had access.
        if (!allowed.has(g.userId)) throw fail(400, "a key change can only keep people who already have access");
        await client.query(
          `INSERT INTO shared_vault_grants (shared_id, user_id, generation, grant_box, can_manage, granted_by) VALUES ($1, $2, $3, $4, $5, $6)`,
          [id, g.userId, body.generation, toBuf(g.grant), g.canManage, userId],
        );
      }
      const seq = await client.query(`UPDATE shared_vaults SET item_seq = item_seq + 1 WHERE id = $1 RETURNING item_seq`, [id]);
      const next = seq.rows[0].item_seq;
      for (const it of body.items) {
        const r = await client.query(
          `UPDATE shared_items SET envelope = $4, key_generation = $5, seq = $6, author = $7, updated_at = now()
            WHERE shared_id = $1 AND id = $2 AND revision = $3 AND NOT is_tombstone`,
          [id, it.id, it.revision, toBuf(it.envelope), body.generation, next, userId],
        );
        if (r.rowCount === 0) throw fail(409, "an item changed meanwhile — reload and try again");
      }
      const left = await client.query(
        `SELECT count(*)::int n FROM shared_items WHERE shared_id = $1 AND NOT is_tombstone AND key_generation < $2`,
        [id, body.generation],
      );
      if (left.rows[0].n > 0) throw fail(409, "every item must be re-sealed in a key change — reload and try again");
      // Old generations' grants are no longer needed by anyone.
      await client.query(`DELETE FROM shared_vault_grants WHERE shared_id = $1 AND generation < $2`, [id, body.generation]);
      await client.query(
        `UPDATE shared_vaults SET key_generation = $2, name_sealed = $3, name_generation = $2, rotation_due = false WHERE id = $1`,
        [id, body.generation, toBuf(body.nameSealed)],
      );
      await logEvent(client, v.org_id, userId, "shared.rotated", null, `gen ${body.generation}`);
    });
    return { ok: true, generation: body.generation };
  });

  // ---------------------------------------------------------------- items

  app.get("/v1/shared/:id/items", async (req) => {
    const { userId } = await requireAuth(req);
    const { id } = z.object({ id: uuid }).parse(req.params);
    const { since } = z.object({ since: z.coerce.number().int().min(0).default(0) }).parse(req.query);
    const { v } = await myAccess(id, userId);
    const rows = await many(
      `SELECT id, revision, key_generation, envelope, is_tombstone, seq FROM shared_items WHERE shared_id = $1 AND seq > $2 ORDER BY seq`,
      [id, since],
    );
    return {
      seq: Number(v.item_seq),
      keyGeneration: v.key_generation,
      items: rows.map((r) => ({
        id: r.id,
        revision: Number(r.revision),
        keyGeneration: r.key_generation,
        envelope: toB64(r.envelope),
        isTombstone: r.is_tombstone,
      })),
    };
  });

  app.post("/v1/shared/:id/items", async (req) => {
    const { userId } = await requireAuth(req);
    const { id } = z.object({ id: uuid }).parse(req.params);
    const body = z
      .object({
        items: z
          .array(z.object({ id: uuid, revision: z.number().int().min(1), keyGeneration: generation, envelope: b64, isTombstone: z.boolean().default(false) }))
          .min(1)
          .max(200),
      })
      .parse(req.body);
    const { v } = await myAccess(id, userId);
    const seq = await tx(async (client) => {
      const s = await client.query(`UPDATE shared_vaults SET item_seq = item_seq + 1 WHERE id = $1 RETURNING item_seq`, [id]);
      const next = s.rows[0].item_seq;
      for (const it of body.items) {
        // Written under the current key only: someone still holding an older key
        // cannot add what the people who stayed would read.
        if (it.keyGeneration !== v.key_generation) throw fail(409, "the shared vault's key changed — reload and try again");
        const r = await client.query(
          `INSERT INTO shared_items (shared_id, id, revision, key_generation, envelope, is_tombstone, seq, author)
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
           ON CONFLICT (shared_id, id) DO UPDATE
                SET revision = EXCLUDED.revision, key_generation = EXCLUDED.key_generation, envelope = EXCLUDED.envelope,
                    is_tombstone = EXCLUDED.is_tombstone, seq = EXCLUDED.seq, author = EXCLUDED.author, updated_at = now()
              WHERE shared_items.revision < EXCLUDED.revision`,
          [id, it.id, it.revision, it.keyGeneration, toBuf(it.envelope), it.isTombstone, next, userId],
        );
        if (r.rowCount === 0) throw fail(409, `someone else changed this item first — reload it`);
      }
      return Number(next);
    });
    return { ok: true, seq };
  });
}
