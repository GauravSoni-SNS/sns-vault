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
      tagline="A safe place for your passwords and important documents. Only you can open it."
      dial={busy ? "spinning" : "idle"}
      dialStatus={busy ? "Locking your vault" : "New vault"}
    >
      <form className="card" onSubmit={submit}>
        <span className="eyebrow">Step 1 of 2 · Choose your main password</span>
        <h2>Create your vault</h2>
        <p className="muted">
          This is the one password you will remember. It opens your vault, and all your other passwords live inside.
          It never leaves this device.
        </p>

        <label>
          Main password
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
          Tip: five or six random words — <em>copper lantern oak river pilot</em> — are stronger and easier to remember
          than a short complicated password.
        </p>

        <label>
          Type it again
          <input
            type="password"
            autoComplete="new-password"
            value={confirm}
            onChange={(e) => setConfirm(e.target.value)}
            disabled={busy}
          />
        </label>
        {mismatch && <div className="hint warn">The two don't match yet.</div>}

        <details className="advanced">
          <summary>Using an old or slow device?</summary>
          <fieldset disabled={busy}>
            <label className="radio">
              <input type="radio" name="kdf-profile" checked={profile === "desktop"} onChange={() => setProfile("desktop")} />
              <span>
                <strong>Normal</strong> — strongest protection. Best for most computers and phones.
              </span>
            </label>
            <label className="radio">
              <input type="radio" name="kdf-profile" checked={profile === "mobile"} onChange={() => setProfile("mobile")} />
              <span>
                <strong>Light</strong> — for older devices with little memory. Opens faster, slightly less protection.
              </span>
            </label>
          </fieldset>
        </details>

        <label className="check">
          <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} disabled={busy} />
          <span>
            I understand: if I forget this password <strong>and</strong> lose the backup words I'm shown next,
            nobody can open my vault — not even SNS Vault. There is no "reset password" button.
          </span>
        </label>

        {error && <p className="error">{error}</p>}

        <div className="row">
          <button type="submit" className="primary big block" disabled={!canSubmit}>
            {busy ? "Creating your vault…" : "Create my vault"}
          </button>
        </div>
        <p className="hint">Next: you'll get 24 backup words to write on paper.</p>

        <div className="divider" />
        <div className="door-links">
          <span className="eyebrow">Already using SNS Vault?</span>
          <button type="button" className="link" onClick={onSignIn} disabled={busy}>
            Open my vault on this device (sign in)
          </button>
          <button type="button" className="link" onClick={onRestore} disabled={busy}>
            Bring my vault back from a backup file
          </button>
          <button type="button" className="link" onClick={onGuardian} disabled={busy}>
            Use this device to approve my important passwords (advanced)
          </button>
        </div>
      </form>
    </Door>
  );
}
