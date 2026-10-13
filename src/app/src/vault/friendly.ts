// Error messages, in words a person can act on.
//
// The core and the worker report precisely ("vault integrity check V5 failed",
// "invalid input: guardian list") because precision is what a log and a
// reviewer need. Someone holding their vault needs to know what happened and
// what to do next. This is the one place that turns the first into the second,
// so every screen says the same thing about the same failure.
//
// Sentinels the interface acts on (PRESENCE_REQUIRED, SINGLE_GUARDIAN) pass
// through untouched: screens compare them exactly.

import { PRESENCE_REQUIRED, TWO_FACTOR_REQUIRED } from "./protocol";

const SENTINELS = new Set([PRESENCE_REQUIRED, TWO_FACTOR_REQUIRED, "SINGLE_GUARDIAN"]);

type Rule = [RegExp, (m: RegExpMatchArray) => string];

const RULES: Rule[] = [
  [
    /^wrong passphrase.*?(\d+) failed attempts, wait (\d+)\s*s/i,
    (m) => `That's not your main password. After ${m[1]} wrong tries, please wait ${m[2]} seconds before trying again.`,
  ],
  [/^wrong passphrase/i, () => "That's not your main password. Check Caps Lock and try again."],
  [
    /too many failed attempts.*wait (\d+)\s*s/i,
    (m) => `Too many wrong tries. Wait ${m[1]} seconds, then try again — this delay is what keeps guessing slow.`,
  ],
  [/^passphrase must be at least (\d+) characters/i, (m) => `Use at least ${m[1]} characters. A few unrelated words work well.`],
  [
    /vault integrity check (V\d+|F\d+) failed/i,
    (m) =>
      `Saving online was paused because the online copy failed a safety check (${m[1]}). ` +
      "Nothing on this device was changed, and your vault still works here. See Safety → Online copy.",
  ],
  [
    /^integrity check failed/i,
    () => "This item couldn't be opened: it doesn't match what your vault expects. It may be damaged or have been altered.",
  ],
  [/^unsupported format version/i, () => "This was made by a newer version of SNS Vault. Update the app and try again."],
  [/^malformed data/i, () => "This data is damaged, or it isn't an SNS Vault file."],
  [/^record not found/i, () => "That item no longer exists. It may have been deleted on another device."],
  [/^vault is locked/i, () => "Your vault is locked. Unlock it to continue."],
  [
    /cannot reach the server|failed to fetch|networkerror/i,
    () => "Can't reach the SNS Vault server right now. Check your internet connection — your vault still works on this device.",
  ],
  [/^(too many requests|too many attempts)/i, () => "Too many tries in a short time. Wait a minute, then try again."],
  [/already taken/i, () => "That email already has an account. Sign in instead."],
  [/^authentication failed/i, () => "That email and main password don't match. Check both and try again."],
  [/^sign-in expired/i, () => "That sign-in took too long or had too many wrong codes. Start again."],
  [/^that code doesn't match/i, () => "That code doesn't match. Use the newest code in your authenticator app, or one of your recovery codes."],
  [/^(unauthorized|not signed in)/i, () => "You're signed out of your account. Sign in again under Safety → Online copy."],
  [/^origin not allowed/i, () => "This address isn't allowed to talk to the SNS Vault server."],
  [/^internal error/i, () => "The server had a problem. Try again in a moment."],
  [/^request failed validation/i, () => "The server didn't accept that request. Try again, and update the app if it keeps happening."],
  [/^invalid input: (.+)$/i, (m) => `That couldn't be done: ${m[1]}.`],
  [
    /clipboard|writeText/i,
    () => "Your browser blocked copying. Click Copy again, or allow clipboard access for this site in the browser's settings.",
  ],
  [/^secure random number generator unavailable/i, () => "This browser can't generate secure random numbers, so it can't be used for a vault."],
];

/** A message a person can act on. */
export function friendly(message: string): string {
  const raw = message.trim();
  if (SENTINELS.has(raw)) return raw;
  for (const [pattern, say] of RULES) {
    const m = raw.match(pattern);
    if (m) return say(m);
  }
  return sentence(raw);
}

/** Capital first letter, final full stop: the worker's messages are lowercase fragments. */
function sentence(s: string): string {
  if (!s) return "Something went wrong. Try again.";
  const first = s[0]!.toUpperCase() + s.slice(1);
  return /[.!?]$/.test(first) ? first : `${first}.`;
}
