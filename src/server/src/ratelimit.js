// Token-bucket rate limiting, per account and in the database.
//
// State lives in Postgres rather than in process memory on purpose: a limit that
// resets when the API restarts is a limit an attacker can clear (master spec,
// Part III §2).

import { query } from "./db.js";

/**
 * Consume one token from a bucket. Returns false when the bucket is empty.
 *
 * The refill is computed from the elapsed time on the database clock, which the
 * client cannot influence.
 */
export async function consume(bucket, capacity, refillPerSecond) {
  const r = await query(
    `INSERT INTO rate_limits (bucket, tokens, updated_at)
          VALUES ($1, $2 - 1, now())
     ON CONFLICT (bucket) DO UPDATE
        SET tokens = LEAST(
                       $2::double precision,
                       rate_limits.tokens + EXTRACT(EPOCH FROM (now() - rate_limits.updated_at)) * $3
                     ) - 1,
            updated_at = now()
      WHERE LEAST(
              $2::double precision,
              rate_limits.tokens + EXTRACT(EPOCH FROM (now() - rate_limits.updated_at)) * $3
            ) >= 1
  RETURNING tokens`,
    [bucket, capacity, refillPerSecond],
  );
  return r.rowCount > 0;
}

/** Per-account limiter for a named action. */
export function accountBucket(action, userId) {
  return `${action}:${userId}`;
}

/** Fallback limiter for unauthenticated endpoints. */
export function ipBucket(action, ipPrefix) {
  return `${action}:ip:${ipPrefix ?? "unknown"}`;
}
