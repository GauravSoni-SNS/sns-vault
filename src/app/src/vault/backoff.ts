// Unlock throttling (master spec, Part III §6).
//
// The server cannot rate-limit master-password guessing — there is no server, and
// by design no server-side verifier. So the client does it, inside the worker,
// before any key derivation is attempted.
//
// Argon2id at 256 MiB already imposes ~1.3 s per guess. This is defence in depth
// against a scripted local attacker, not the primary control.
//
// **Clock resistance.** Elapsed time is credited only from `performance.now()`,
// measured while this worker is alive. Wall-clock time is never trusted, so
// neither moving the system clock forward nor backward can clear a penalty. The
// cost of that choice: a penalty does not decay while the app is closed, so a
// restart does not shorten a wait. That is the conservative direction, and it is
// stated in the UI rather than hidden.
//
// **Honest limitation.** Browsers have no OS-protected storage. This state lives
// in IndexedDB, which a determined local attacker with a debugger can edit. On the
// desktop build it moves to OS secure storage. The Argon2id cost is what actually
// holds.

import * as store from "./storage";

export interface BackoffState {
  /** Consecutive failed unlock attempts. */
  failures: number;
  /** Penalty still to serve, in milliseconds. */
  penaltyMsRemaining: number;
}

const EMPTY: BackoffState = { failures: 0, penaltyMsRemaining: 0 };

/** Penalty applied after the nth consecutive failure (index = failure count). */
function penaltyFor(failures: number): number {
  if (failures <= 2) return 0;
  if (failures === 3) return 5_000;
  if (failures === 4) return 15_000;
  if (failures === 5) return 60_000;
  if (failures <= 9) return 5 * 60_000;
  return 30 * 60_000;
}

let cached: BackoffState | null = null;
/** Monotonic mark at which the current penalty started counting down. */
let servingSince: number | null = null;

async function load(): Promise<BackoffState> {
  if (cached) return cached;
  const stored = await store.getBackoff();
  cached = stored ? { failures: stored.failures, penaltyMsRemaining: stored.penaltyMsRemaining } : { ...EMPTY };
  if (cached.penaltyMsRemaining > 0) servingSince = performance.now();
  return cached;
}

async function persist(state: BackoffState): Promise<void> {
  cached = state;
  await store.putBackoff(state);
}

/** Credit only time this worker actually observed passing. */
function creditElapsed(state: BackoffState): BackoffState {
  if (state.penaltyMsRemaining <= 0 || servingSince === null) return state;
  const elapsed = Math.max(0, performance.now() - servingSince);
  servingSince = performance.now();
  return { ...state, penaltyMsRemaining: Math.max(0, state.penaltyMsRemaining - elapsed) };
}

/** Milliseconds the caller must wait before an unlock will be attempted. */
export async function remainingMs(): Promise<number> {
  const state = creditElapsed(await load());
  cached = state;
  return Math.ceil(state.penaltyMsRemaining);
}

export async function currentFailures(): Promise<number> {
  return (await load()).failures;
}

export async function recordFailure(): Promise<{ failures: number; penaltyMs: number }> {
  const state = creditElapsed(await load());
  const failures = state.failures + 1;
  const penaltyMs = penaltyFor(failures);
  servingSince = performance.now();
  await persist({ failures, penaltyMsRemaining: penaltyMs });
  return { failures, penaltyMs };
}

export async function recordSuccess(): Promise<void> {
  servingSince = null;
  await persist({ ...EMPTY });
}

/** Forget the in-memory copy; the next call re-reads storage. Used after a wipe. */
export function reset(): void {
  cached = null;
  servingSince = null;
}
