import { type FormEvent, useState } from "react";
import { Door } from "../components/Door";
import { call, passphraseBytes } from "../vault/client";
import type { KdfProfile, UnlockInfo } from "../vault/protocol";

const MIN_CHARS = 12;

export function SetupScreen({
  onCreated,
  onRestore,
  onGuardian,
  onSignIn,
}: {
  onCreated: (info: UnlockInfo) => void | Promise<void>;
  /** Restore an existing vault from a backup file instead of making a new one. */
  onRestore: () => void;
  /** Make this browser a guardian for a vault held on another device. */
  onGuardian: () => void;
  /** Open an existing vault, held on the server, in this browser. */
  onSignIn: () => void;
}) {
  const [pass, setPass] = useState("");
  const [confirm, setConfirm] = useState("");
  const [profile, setProfile] = useState<KdfProfile>("desktop");
  const [ack, setAck] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const chars = [...pass.normalize("NFKC")].length;
  const tooShort = chars < MIN_CHARS;
  const mismatch = confirm.length > 0 && pass !== confirm;
  const canSubmit = !tooShort && pass === confirm && ack && !busy;

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!canSubmit) return;
    setBusy(true);
    setError(null);
    const bytes = passphraseBytes(pass);
    // Drop the strings from component state before the slow derivation starts.
    setPass("");
    setConfirm("");
    try {
      const info = await call("create", { passphrase: bytes, profile }, [bytes.buffer]);
      await onCreated(info);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setBusy(false);
    }
  }

  // A rough, honest guide rather than a score: length is what the policy
  // enforces, and word count is the advice that actually helps people.
  const words = pass.trim().split(/\s+|-/).filter(Boolean).length;
  const strength = tooShort ? 0 : chars >= 24 || words >= 5 ? 3 : chars >= 16 || words >= 4 ? 2 : 1;
  const strengthLabel = ["Too short", "Acceptable", "Good", "Strong"][strength];

  return (
    <Door
      title="Your private vault"
      tagline="Passwords and documents, encrypted on this device with a key only you hold."
      dial={busy ? "spinning" : "idle"}
      dialStatus={busy ? "Forging your vault key" : "New vault"}
    >
      <form className="card" onSubmit={submit}>
        <span className="eyebrow">Step 1 of 2 · Choose a passphrase</span>
        <h2>Create your vault</h2>
        <p className="muted">
          Your master passphrase never leaves this browser. It is stretched with Argon2id and used to unlock a random
          vault key that encrypts everything you store.
        </p>

        <label>
          Master passphrase
          <input
            type="password"
            autoComplete="new-password"
            value={pass}
            onChange={(e) => setPass(e.target.value)}
            disabled={busy}
            autoFocus
          />
        </label>
        <div className="strength" data-level={strength} aria-live="polite">
          <span className="strength-bar">
            <i />
            <i />
            <i />
          </span>
          <span className="strength-label">
            {pass ? strengthLabel : `${MIN_CHARS}+ characters`}
            {pass && tooShort && ` · ${chars} / ${MIN_CHARS}`}
          </span>
        </div>
        <p className="hint">
          Tip: five or six unrelated words — <em>copper lantern oak river pilot</em> — are stronger and easier to
          remember than a short complex password.
        </p>

        <label>
          Confirm passphrase
          <input
            type="password"
            autoComplete="new-password"
            value={confirm}
            onChange={(e) => setConfirm(e.target.value)}
            disabled={busy}
          />
        </label>
        {mismatch && <div className="hint warn">The two passphrases do not match yet.</div>}

        <details className="advanced">
          <summary>Key-derivation strength</summary>
          <fieldset disabled={busy}>
            <label className="radio">
              <input type="radio" checked={profile === "desktop"} onChange={() => setProfile("desktop")} />
              <span>
                <strong>Desktop</strong> — Argon2id, 256 MiB, 3 passes. Recommended.
              </span>
            </label>
            <label className="radio">
              <input type="radio" checked={profile === "mobile"} onChange={() => setProfile("mobile")} />
              <span>
                <strong>Low-memory device</strong> — Argon2id, 64 MiB, 4 passes.
              </span>
            </label>
          </fieldset>
        </details>

        <label className="check">
          <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} disabled={busy} />
          <span>
            I understand that if I lose <strong>both</strong> this passphrase and the recovery key I am about to be
            shown, this vault cannot be opened by anyone — not by SNS Vault, not by anyone else. There is no
            operator path and no support path.
          </span>
        </label>

        {error && <p className="error">{error}</p>}

        <div className="row">
          <button type="submit" className="primary big block" disabled={!canSubmit}>
            {busy ? "Creating your vault…" : "Create vault"}
          </button>
        </div>
        <p className="hint">Next, you will be given a 24-word recovery key to write down.</p>

        <div className="divider" />
        <div className="door-links">
          <span className="eyebrow">Not your first device?</span>
          <button type="button" className="link" onClick={onSignIn} disabled={busy}>
            I already have a vault — sign in and open it here
          </button>
          <button type="button" className="link" onClick={onRestore} disabled={busy}>
            Already have a vault? Restore it from a backup file
          </button>
          <button type="button" className="link" onClick={onGuardian} disabled={busy}>
            Use this browser as a guardian for a vault on another device
          </button>
        </div>
      </form>
    </Door>
  );
}
