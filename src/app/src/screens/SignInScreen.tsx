import { type FormEvent, useState } from "react";
import { Door } from "../components/Door";
import { call, passphraseBytes } from "../vault/client";
import { accountLabelError, foldLabel, TWO_FACTOR_REQUIRED, type UnlockInfo } from "../vault/protocol";
import { SecondStep } from "../components/SecondStep";

// Sign in on any device (new flow, 2026-10-13): email + main password. The
// password proves who you are to the server (as a signature — it is never sent)
// and then opens the vault from its online copy. The device is added to the
// vault's device list on its own; the person's other devices say so.

export function SignInScreen({
  onOpened,
  onBack,
  onCreate,
}: {
  onOpened: (i: UnlockInfo) => void | Promise<void>;
  onBack: () => void;
  onCreate: () => void;
}) {
  const [label, setLabel] = useState("");
  const [pass, setPass] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [secondStep, setSecondStep] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    const fault = accountLabelError(label);
    if (fault) {
      setError(fault);
      return;
    }
    if (!pass || busy) return;
    setBusy(true);
    setError(null);
    const bytes = passphraseBytes(pass);
    setPass("");
    try {
      const info = await call("signInAndOpen", { label: foldLabel(label), passphrase: bytes }, [bytes.buffer]);
      await onOpened(info);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (msg === TWO_FACTOR_REQUIRED) setSecondStep(true);
      else setError(msg);
      setBusy(false);
    }
  }

  return (
    <Door
      title="Welcome back"
      tagline="Sign in with the same email and main password you use everywhere."
      dial={busy ? "spinning" : "idle"}
      dialStatus={busy ? "Signing in and opening" : "Your vault"}
    >
      {secondStep ? (
        <div className="card">
          <SecondStep
            onDone={async (r) => {
              if (r.opened) await onOpened(r.opened);
            }}
            onCancel={() => setSecondStep(false)}
          />
        </div>
      ) : (
      <form className="card" onSubmit={submit}>
        <h2>Sign in</h2>
        <label>
          Email
          <input
            type="email"
            value={label}
            onChange={(e) => setLabel(e.target.value)}
            autoComplete="username"
            placeholder="you@example.com"
            autoFocus
            disabled={busy}
          />
        </label>
        <label>
          Main password
          <input type="password" autoComplete="current-password" value={pass} onChange={(e) => setPass(e.target.value)} disabled={busy} />
        </label>
        <p className="hint">
          Your main password is never sent — this device uses it to prove it's you, then opens your vault here. If
          two-step sign-in is on, you'll be asked for the code from your phone next.
        </p>
        {error && <p className="error">{error}</p>}
        <div className="row">
          <button type="submit" className="primary big block" disabled={busy || !label || !pass}>
            {busy ? "Opening your vault…" : "Sign in"}
          </button>
        </div>
        <p className="hint center-text">
          New here?{" "}
          <button type="button" className="link inline" onClick={onCreate} disabled={busy}>
            Create an account
          </button>
          {" · "}
          <button type="button" className="link inline" onClick={onBack} disabled={busy}>
            Back
          </button>
        </p>
      </form>
      )}
    </Door>
  );
}
