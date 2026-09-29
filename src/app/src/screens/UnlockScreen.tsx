import { type FormEvent, useEffect, useState } from "react";
import { Door } from "../components/Door";
import { Icon } from "../components/Icon";
import { call, passphraseBytes } from "../vault/client";
import type { LockReason, UnlockInfo } from "../vault/protocol";

const WIPE_PHRASE = "DELETE";

const LOCK_NOTICE: Record<LockReason, string> = {
  manual: "",
  idle: "Locked automatically after a period of inactivity.",
  hidden: "Locked automatically because this tab was in the background.",
  shutdown: "",
};

export function UnlockScreen({
  reason,
  fromServer,
  onUnlocked,
  onWiped,
  onRecover,
  onRestore,
}: {
  reason: LockReason | null;
  /** Nothing is stored locally; the vault will be opened from the server's copy. */
  fromServer: boolean;
  onUnlocked: (i: UnlockInfo) => void | Promise<void>;
  onWiped: () => void;
  /** Start the 24-word recovery flow. */
  onRecover: () => void;
  /** Restore from a backup file. */
  onRestore: () => void;
}) {
  const [pass, setPass] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [wiping, setWiping] = useState(false);
  const [wipeText, setWipeText] = useState("");
  const [lockoutMs, setLockoutMs] = useState(0);
  const [failures, setFailures] = useState(0);

  // Poll the worker for the throttle state; it owns the countdown, not the page.
  useEffect(() => {
    let live = true;
    const tick = async () => {
      try {
        const s = await call("status", undefined);
        if (!live) return;
        setLockoutMs(s.lockoutMsRemaining);
        setFailures(s.failures);
      } catch {
        /* status is advisory here */
      }
    };
    void tick();
    const t = setInterval(tick, 1000);
    return () => {
      live = false;
      clearInterval(t);
    };
  }, []);

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!pass || busy) return;
    setBusy(true);
    setError(null);
    const bytes = passphraseBytes(pass);
    setPass("");
    try {
      await onUnlocked(await call("unlock", { passphrase: bytes }, [bytes.buffer]));
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setBusy(false);
    }
  }

  async function wipe() {
    if (wipeText !== WIPE_PHRASE) return;
    await call("wipe", undefined);
    onWiped();
  }

  return (
    <Door
      title="Welcome back"
      tagline="Your vault is locked. Enter your master passphrase to open it."
      dial={busy ? "spinning" : "idle"}
      dialStatus={busy ? (fromServer ? "Fetching and deriving keys" : "Deriving keys") : "Locked"}
    >
      <form className="card" onSubmit={submit}>
        <span className="eyebrow">Unlock</span>
        <h2>Enter your passphrase</h2>
        {reason && LOCK_NOTICE[reason] && <p className="hint">{LOCK_NOTICE[reason]}</p>}
        {fromServer && (
          <p className="hint">
            Nothing is stored in this browser, so your vault will be fetched from the server's encrypted copy. Your
            passphrase is what opens it — the server cannot.
          </p>
        )}
        <label>
          Master passphrase
          <input
            type="password"
            autoComplete="current-password"
            value={pass}
            onChange={(e) => setPass(e.target.value)}
            disabled={busy}
            autoFocus
          />
        </label>
        {error && <p className="error">{error}</p>}
        {lockoutMs > 0 && (
          <p className="error">
            Too many failed attempts. Try again in {Math.ceil(lockoutMs / 1000)}s. The wait does not shrink by
            restarting or by changing the system clock.
          </p>
        )}
        {lockoutMs === 0 && failures > 0 && (
          <p className="hint warn">
            {failures} failed attempt{failures === 1 ? "" : "s"} since the last unlock.
          </p>
        )}
        <div className="row">
          <button type="submit" className="primary big block" disabled={!pass || busy || lockoutMs > 0}>
            {busy ? "Opening your vault…" : fromServer ? "Unlock from server" : "Unlock"}
          </button>
        </div>
        <p className="hint">Opening takes a moment on purpose — it is what makes guessing your passphrase slow.</p>

        <div className="divider" />
        {!wiping ? (
          <div className="door-links">
            {/* The recovery key comes first: for someone who has one, this is
                the answer, and the destructive option below is not. */}
            <span className="eyebrow">Can't get in?</span>
            <button type="button" className="link" onClick={onRecover}>
              I forgot my passphrase — use my 24-word recovery key
            </button>
            <button type="button" className="link" onClick={onRestore}>
              I have a backup file — restore from it
            </button>
            <button type="button" className="link" onClick={() => setWiping(true)}>
              I have neither — delete this local vault and start over
            </button>
          </div>
        ) : (
          <div className="danger-zone">
            <p>
              <strong>This permanently deletes the vault stored in this browser.</strong> Without the passphrase, a
              recovery key or a backup, its contents cannot be recovered by anyone. Type <code>{WIPE_PHRASE}</code> to
              confirm.
            </p>
            <input value={wipeText} onChange={(e) => setWipeText(e.target.value)} aria-label="Type DELETE to confirm" />
            <div className="row">
              <button type="button" onClick={() => (setWiping(false), setWipeText(""))}>
                <Icon name="arrow-left" /> Keep my vault
              </button>
              <button type="button" className="danger" disabled={wipeText !== WIPE_PHRASE} onClick={wipe}>
                Delete vault
              </button>
            </div>
          </div>
        )}
      </form>
    </Door>
  );
}
