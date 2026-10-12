// Password health: which saved passwords are weak, and which are used twice.
//
// Runs inside the vault worker, next to the decrypted items; only the verdicts
// ("weak: too short", "used on 3 sites") ever leave it — never a password.
// The rules are deliberately simple and explainable: a person must be able to
// read the reason and know what to do.

/** A short list of the passwords people pick most; anything on it is weak however long. */
const COMMON = new Set([
  "password", "password1", "password123", "passw0rd", "123456", "1234567", "12345678", "123456789", "1234567890",
  "qwerty", "qwerty123", "qwertyuiop", "abc123", "111111", "000000", "iloveyou", "admin", "admin123", "welcome",
  "welcome1", "letmein", "monkey", "dragon", "sunshine", "princess", "football", "cricket", "india123", "india@123",
  "pass@123", "password@123", "test123", "test@123", "changeme", "secret", "login", "master", "hello123",
]);

export type Strength = "weak" | "ok" | "strong";

export interface Verdict {
  strength: Strength;
  /** Why it is weak, in words a person can act on. Empty when not weak. */
  reason: string;
}

function isSequence(p: string): boolean {
  const s = p.toLowerCase();
  if (s.length < 4) return false;
  let up = true;
  let down = true;
  for (let i = 1; i < s.length; i++) {
    const d = s.charCodeAt(i) - s.charCodeAt(i - 1);
    if (d !== 1) up = false;
    if (d !== -1) down = false;
  }
  return up || down;
}

/** How strong one password is, and why not if it isn't. */
export function strengthOf(password: string): Verdict {
  const p = password;
  const lower = p.toLowerCase();
  const chars = [...p].length;
  if (chars === 0) return { strength: "weak", reason: "It's empty." };
  if (COMMON.has(lower) || COMMON.has(lower.replace(/[!@#$.]+$/, ""))) {
    return { strength: "weak", reason: "It's one of the most common passwords — it's guessed first." };
  }
  if (new Set(lower).size <= 2) return { strength: "weak", reason: "It repeats the same character." };
  if (isSequence(p)) return { strength: "weak", reason: "It's a simple sequence like 1234 or abcd." };
  if (/^\d+$/.test(p) && chars < 12) return { strength: "weak", reason: "It's only numbers and too short." };
  if (chars < 10) return { strength: "weak", reason: `It's only ${chars} characters long — use at least 12.` };

  const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((re) => re.test(p)).length;
  const words = p.trim().split(/[\s\-_.]+/).filter((w) => w.length >= 3).length;
  if (chars >= 16 || (chars >= 12 && classes >= 3) || words >= 4) return { strength: "strong", reason: "" };
  return { strength: "ok", reason: "" };
}

export interface HealthItem {
  id: string;
  title: string;
  password: string;
}

export interface HealthReport {
  checked: number;
  weak: Array<{ id: string; title: string; reason: string }>;
  /** Groups of items sharing one password (two or more each). */
  reused: Array<{ ids: string[]; titles: string[] }>;
  strong: number;
}

/** Check a set of items. Passwords are compared here and never returned. */
export function checkHealth(items: readonly HealthItem[]): HealthReport {
  const report: HealthReport = { checked: items.length, weak: [], reused: [], strong: 0 };
  const byPassword = new Map<string, HealthItem[]>();
  for (const item of items) {
    const v = strengthOf(item.password);
    if (v.strength === "weak") report.weak.push({ id: item.id, title: item.title, reason: v.reason });
    if (v.strength === "strong") report.strong++;
    if (item.password) {
      const group = byPassword.get(item.password) ?? [];
      group.push(item);
      byPassword.set(item.password, group);
    }
  }
  for (const group of byPassword.values()) {
    if (group.length > 1) report.reused.push({ ids: group.map((g) => g.id), titles: group.map((g) => g.title) });
  }
  report.reused.sort((a, b) => b.ids.length - a.ids.length);
  return report;
}
