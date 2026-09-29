// Clipboard handling (master spec, Part VIII §4).
//
// Copying a password puts it into shared OS state. These controls bound how long
// it stays there. They run on the page, because the Clipboard API is not available
// to a worker — so the secret is in the page only for the moment it is written.
//
// **What a web page cannot do**, and the UI says so rather than implying otherwise:
//
//   - Windows Clipboard History (Win+V) and Cloud Clipboard copy the value into
//     system storage. Suppressing that needs the `ExcludeClipboardContentFrom...`
//     clipboard formats, which are reachable from a native app and not from a
//     browser. The desktop build will set them (Part VIII §4).
//   - macOS `org.nspasteboard.ConcealedType`, which asks clipboard managers to
//     skip an entry, is likewise unavailable here.
//
// So on the web, "clears in 20 seconds" means the clipboard itself is cleared —
// not that every clipboard manager and sync service has forgotten the value.

export type ClearOutcome = "cleared" | "superseded" | "unavailable" | "cancelled";

export interface CopyHandle {
  /** Resolves when the timed clear finishes, or the copy is superseded. */
  done: Promise<ClearOutcome>;
  /** Clear immediately. */
  clearNow: () => void;
}

let active: { value: string; timer: ReturnType<typeof setTimeout>; settle: (o: ClearOutcome) => void } | null = null;

/**
 * Clear the clipboard, but only if it still holds the value we put there.
 *
 * Reading the clipboard needs permission. If it is refused we deliberately do
 * NOT blank the clipboard: the user has very likely copied something else since,
 * and destroying that would be a worse failure than leaving our value in place.
 * The UI surfaces this state and offers a manual clear.
 */
async function clearIfStillOurs(value: string): Promise<ClearOutcome> {
  try {
    const current = await navigator.clipboard.readText();
    if (current !== value) return "superseded";
    await navigator.clipboard.writeText("");
    return "cleared";
  } catch {
    return "unavailable";
  }
}

export async function copySecret(value: string, ttlMs: number): Promise<CopyHandle> {
  cancelActive("superseded");
  await navigator.clipboard.writeText(value);

  let settle: (o: ClearOutcome) => void = () => {};
  const done = new Promise<ClearOutcome>((resolve) => {
    settle = resolve;
  });

  const fire = () => {
    const entry = active;
    active = null;
    if (!entry) return;
    void clearIfStillOurs(entry.value).then(entry.settle);
  };

  const timer = setTimeout(fire, Math.max(1_000, ttlMs));
  active = { value, timer, settle };

  return {
    done,
    clearNow: () => {
      if (!active) return;
      clearTimeout(active.timer);
      fire();
    },
  };
}

function cancelActive(outcome: ClearOutcome): void {
  if (!active) return;
  clearTimeout(active.timer);
  active.settle(outcome);
  active = null;
}

/** Called when the vault locks: anything we copied is cleared immediately. */
export async function clearOnLock(): Promise<ClearOutcome> {
  const entry = active;
  if (!entry) return "cancelled";
  clearTimeout(entry.timer);
  active = null;
  const outcome = await clearIfStillOurs(entry.value);
  entry.settle(outcome);
  return outcome;
}

export function hasPendingCopy(): boolean {
  return active !== null;
}
