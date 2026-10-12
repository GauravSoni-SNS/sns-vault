import { type FormEvent, useState } from "react";
import { call } from "../vault/client";
import type { UnlockInfo } from "../vault/protocol";
import { Icon } from "./Icon";

// The second step of account sign-in: a six-digit code from the authenticator
// app, or one of the one-time recovery codes. Shown only when the account has
// two-step sign-in turned on and the passphrase step has already passed.

export function SecondStep({
  onDone,
  onCancel,
}: {
  onDone: (r: { usedRecoveryCode: boolean; opened: UnlockInfo | null }) => void | Promise<void>;
  onCancel: () => void;
}) {
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    const value = code.trim();
    if (value.length < 6 || busy) return;
    setBusy(true);
    setError(null);
    try {
      const r = await call("signInSecondStep", { code: value });
      setCode("");
      await onDone(r);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setBusy(false);
    }
  }

  return (
    <form className="second-step" onSubmit={submit}>
      <div className="presence-head">
        <Icon name="phone" />
        <strong>One more step</strong>
      </div>
      <p className="small muted">
        Open your authenticator app and type the 6-digit code for <strong>SNS Vault</strong>. Lost your phone? Use one of
        your recovery codes instead.
      </p>
      <label>
        Code
        <input
          className="code-input"
          value={code}
          onChange={(e) => setCode(e.target.value.toUpperCase().replace(/[^0-9A-Z -]/g, ""))}
          placeholder="123 456"
          autoComplete="one-time-code"
          inputMode="text"
          maxLength={14}
          autoFocus
          disabled={busy}
        />
      </label>
      {error && <p className="error">{error}</p>}
      <div className="row wrap">
        <button type="submit" className="primary big" disabled={busy || code.trim().length < 6}>
          {busy ? "Checking…" : "Continue"}
        </button>
        <button type="button" onClick={onCancel} disabled={busy}>
          Cancel
        </button>
      </div>
    </form>
  );
}
