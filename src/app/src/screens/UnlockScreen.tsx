import { type FormEvent, useEffect, useState } from "react";
import { Door } from "../components/Door";
import { Icon } from "../components/Icon";
import { call, passphraseBytes } from "../vault/client";
import type { LockReason, UnlockInfo } from "../vault/protocol";

const WIPE_PHRASE = "DELETE";

const LOCK_NOTICE: Record<LockReason, string> = {
  manual: "",
  idle: "Locked by itself because you were away for a while. Your things are safe.",
  hidden: "Locked by itself because you switched to another tab or app. Your things are safe.",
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
      tagline="Your vault is locked. Type your main password to open it."
      dial={busy ? "spinning" : "idle"}
      dialStatus={busy ? (fromServer ? "Downloading and opening" : "Opening") : "Locked"}
    >
      <form className="card" onSubmit={submit}>
        <span className="eyebrow">Open your vault</span>
        <h2>Type your main password</h2>
        {reason && LOCK_NOTICE[reason] && <p className="hint">{LOCK_NOTICE[reason]}</p>}
        {fromServer && (
          <p className="hint">
            Your vault isn't on this device yet, so it will be downloaded from your locked online copy. Only your main
            password can open it.
          </p>
        )}
        <label>
          Main password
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
            Too many wrong tries. Please wait {Math.ceil(lockoutMs / 1000)} seconds, then try again. (Restarting
            doesn't skip the wait — it protects you from someone guessing.)
          </p>
        )}
        {lockoutMs === 0 && failures > 0 && (
          <p className="hint warn">
            {failures} wrong {failures === 1 ? "try" : "tries"} since you last opened it. Check Caps Lock.
          </p>
        )}
        <div className="row">
          <button type="submit" className="primary big block" disabled={!pass || busy || lockoutMs > 0}>
            {busy ? "Opening your vault…" : "Open my vault"}
          </button>
        </div>
        <p className="hint">Opening takes a few seconds on purpose — that slowness stops anyone guessing your password.</p>

        <div className="divider" />
        {!wiping ? (
          <div className="door-links">
            {/* The recovery key comes first: for someone who has one, this is
                the answer, and the destructive option below is not. */}
            <span className="eyebrow">Can't get in?</span>
            <button type="button" className="link" onClick={onRecover}>
              I forgot my password — use my 24 backup words
            </button>
            <button type="button" className="link" onClick={onRestore}>
              I have a backup file — bring my vault back from it
            </button>
            <button type="button" className="link" onClick={() => setWiping(true)}>
              I have neither — delete this vault and start again
            </button>
          </div>
        ) : (
          <div className="danger-zone">
            <p>
              <strong>This deletes the vault on this device for good.</strong> Without your main password, your backup
              words or a backup file, nobody can get what was inside back. Type <code>{WIPE_PHRASE}</code> to confirm.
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
