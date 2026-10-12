import { type FormEvent, useState } from "react";
import { Door } from "../components/Door";
import { call, passphraseBytes } from "../vault/client";
import { accountLabelError, foldLabel, TWO_FACTOR_REQUIRED, type UnlockInfo } from "../vault/protocol";
import { SecondStep } from "../components/SecondStep";

// Opening an existing vault in a new browser.
//
// One form: the account name and the master passphrase. The passphrase proves
// who you are to the server (as a signature — it is never sent) and then opens
// the vault from the server's encrypted copy. A browser opened this way joins as
// a new device, waiting for approval by one you already use; until then it can
// read your vault but your guardians will not answer it.

export function SignInScreen({ onOpened, onBack }: { onOpened: (i: UnlockInfo) => void | Promise<void>; onBack: () => void }) {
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
      title="Open your vault here"
      tagline="Already use SNS Vault on another device? Sign in and your vault comes to this device, still locked."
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
        <span className="eyebrow">Sign in</span>
        <h2>Sign in to your online copy</h2>
        <label>
          The name you chose for your online copy
          <input value={label} onChange={(e) => setLabel(e.target.value)} autoComplete="username" autoFocus disabled={busy} />
        </label>
        <label>
          Main password
          <input type="password" autoComplete="current-password" value={pass} onChange={(e) => setPass(e.target.value)} disabled={busy} />
        </label>
        <p className="hint">
          Your main password is never sent — this device uses it to prove it's you, then opens your vault here.
        </p>
        {error && <p className="error">{error}</p>}
        <div className="row">
          <button type="submit" className="primary big block" disabled={busy || !label || !pass}>
            {busy ? "Opening your vault…" : "Sign in and open my vault"}
          </button>
        </div>
        <div className="divider" />
        <button type="button" className="link" onClick={onBack} disabled={busy}>
          Back
        </button>
      </form>
      )}
    </Door>
  );
}
