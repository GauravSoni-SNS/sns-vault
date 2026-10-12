// Security events (master spec, Part III §7).
//
// Never logged here: passphrases, keys, envelopes, record fields, filenames,
// tokens, cookies, or anything derived from them. The event type is drawn from a
// fixed list, and the only free-form values are a truncated IP and a coarse
// user-agent class.

import { randomUUID } from "node:crypto";
import { query } from "./db.js";

export const EVENTS = new Set([
  "auth.success",
  "auth.failure",
  "auth.counter_regression",
  "account_key.registered",
  "device.enrolment_requested",
  "device.enrolment_approved",
  "device.enrolment_rejected",
  "guardian.pairing_opened",
  "guardian.paired",
  "guardian.revoked",
  "relay.request",
  "relay.response",
  "vault.plaintext_export",
  "session.rotated",
  "session.revoked_all",
  "device.registered",
  "device.revoked",
  "vault.created",
  "vault.header_fetched",
  "vault.header_replaced",
  "sync.pushed",
  "sync.rejected",
  "rate_limit.tripped",
  "2fa.challenged",
  "2fa.passed",
  "2fa.failed",
  "2fa.recovery_code_used",
  "2fa.enabled",
  "2fa.disabled",
]);

/**
 * IPv4 is truncated to /24 and IPv6 to /48 before storage, so the log is useful
 * for "was that me?" without being a location history.
 */
export function truncateIp(ip) {
  if (typeof ip !== "string") return null;
  const v4 = ip.replace(/^::ffff:/, "");
  if (/^\d+\.\d+\.\d+\.\d+$/.test(v4)) {
    const p = v4.split(".");
    return `${p[0]}.${p[1]}.${p[2]}.0/24`;
  }
  if (v4.includes(":")) {
    const groups = v4.split(":").slice(0, 3);
    while (groups.length < 3) groups.push("0");
    return `${groups.join(":")}::/48`;
  }
  return null;
}

/** Coarse class only — the full user-agent string is a fingerprint. */
export function userAgentClass(ua) {
  if (typeof ua !== "string") return null;
  if (/edg\//i.test(ua)) return "edge";
  if (/chrome\//i.test(ua)) return "chrome";
  if (/firefox\//i.test(ua)) return "firefox";
  if (/safari\//i.test(ua)) return "safari";
  return "other";
}

export async function audit(userId, deviceId, eventType, ipPrefix = null, uaClass = null) {
  if (!EVENTS.has(eventType)) {
    // An unknown event type is a programming error, not something to store.
    throw new Error(`unknown audit event: ${eventType}`);
  }
  await query(
    `INSERT INTO audit_events (id, user_id, device_id, event_type, ip_prefix, user_agent_class)
     VALUES ($1, $2, $3, $4, $5, $6)`,
    [randomUUID(), userId, deviceId, eventType, ipPrefix, uaClass],
  );
}
