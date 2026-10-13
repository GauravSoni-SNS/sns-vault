import { type FormEvent, useState } from "react";
import { Door } from "../components/Door";
import { call, passphraseBytes } from "../vault/client";
import { emailError, foldLabel, type KdfProfile, type UnlockInfo } from "../vault/protocol";

const MIN_CHARS = 12;

// Create account (new flow, 2026-10-13): email + one main password. The account
// is registered and the vault created in one go (worker: signUp), so the vault
// is online from the start — there is no separate "turn on online copy" step.
// The 24 backup words come next (App: recovery-key phase).

export function SetupScreen({
  onCreated,
  onSignIn,
  onBack,
}: {
  onCreated: (info: UnlockInfo) => void | Promise<void>;
  /** "Already have an account?" */
  onSignIn: () => void;
  /** Back to the Welcome screen. */
  onBack: () => void;
}) {
  const [email, setEmail] = useState("");
  const [emailFault, setEmailFault] = useState<string | null>(null);
  const [pass, setPass] = useState("");
  const [confirm, setConfirm] = useState("");
  const [profile, setProfile] = useState<KdfProfile>("desktop");
  const [ack, setAck] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const chars = [...pass.normalize("NFKC")].length;
  const tooShort = chars < MIN_CHARS;
  const mismatch = confirm.length > 0 && pass !== confirm;
  const canSubmit = !tooShort && pass === confirm && ack && email.trim() !== "" && !busy;

  async function submit(e: FormEvent) {
    e.preventDefault();
    const fault = emailError(email);
    setEmailFault(fault);
    if (fault || !canSubmit) return;
    setBusy(true);
    setError(null);
    const bytes = passphraseBytes(pass);
    // Drop the strings from component state before the slow derivation starts.
    setPass("");
    setConfirm("");
    try {
      const info = await call("signUp", { email: foldLabel(email), passphrase: bytes, profile }, [bytes.buffer]);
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
      title="Create your account"
      tagline="One email and one main password — for the website, the apps and the browser extension."
      dial={busy ? "spinning" : "idle"}
      dialStatus={busy ? "Creating your account" : "New account"}
    >
      <form className="card" onSubmit={submit}>
        <span className="eyebrow">Step 1 of 2</span>
        <h2>Create your account</h2>

        <label>
          Email
          <input
            type="email"
            autoComplete="username"
            value={email}
            onChange={(e) => (setEmail(e.target.value), setEmailFault(null))}
            disabled={busy}
            placeholder="you@example.com"
            autoFocus
          />
        </label>
        {emailFault && <p className="error">{emailFault}</p>}

        <label>
          Main password
          <input
            type="password"
            autoComplete="new-password"
            value={pass}
            onChange={(e) => setPass(e.target.value)}
            disabled={busy}
            placeholder={`At least ${MIN_CHARS} characters`}
          />
        </label>
        <div className="strength" data-level={strength} aria-live="polite">
          <span className="strength-bar">
            <i />
            <i />
            <i />
          </span>
          <span className="strength-label">
            {pass ? strengthLabel : "5 random words is strongest"}
            {pass && tooShort && ` · ${chars} / ${MIN_CHARS}`}
          </span>
        </div>
        <p className="hint">
          This is the one password you remember. It opens your vault and never leaves your device — we never see it.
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

        <label className="check">
          <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} disabled={busy} />
          <span>
            I understand: nobody can reset my main password — not even SNS Vault. My backup words (next step) are
            the only other way in.
          </span>
        </label>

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

        {error && <p className="error">{error}</p>}

        <button type="submit" className="primary big block" disabled={!canSubmit}>
          {busy ? "Creating your account…" : "Create account"}
        </button>

        <p className="hint center-text">
          Already have an account?{" "}
          <button type="button" className="link inline" onClick={onSignIn} disabled={busy}>
            Sign in
          </button>
          {" · "}
          <button type="button" className="link inline" onClick={onBack} disabled={busy}>
            Back
          </button>
        </p>
      </form>
    </Door>
  );
}
