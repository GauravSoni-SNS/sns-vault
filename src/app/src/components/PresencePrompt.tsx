import { type FormEvent, useState } from "react";
import { call, passphraseBytes } from "../vault/client";
import { Icon } from "./Icon";

// The Tier A presence gate (Part IX §2), as a person meets it.
//
// The wording is the specification's, nearly verbatim, because it is the honest
// description and most products get it wrong: this stops someone using your
// computer while you are away from it. It does not stop software already
// running on it.

export function PresencePrompt({
  onConfirmed,
  onCancel,
  reason,
}: {
  onConfirmed: () => void;
  onCancel: () => void;
  /** Why the passphrase is being asked for, when it is not to show a password. */
  reason?: string;
}) {
  const [pass, setPass] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!pass || busy) return;
    setBusy(true);
    setError(null);
    const bytes = passphraseBytes(pass);
    setPass("");
    try {
      const { ok } = await call("presenceConfirm", { passphrase: bytes }, [bytes.buffer]);
      if (ok) onConfirmed();
      else setError("That is not your master passphrase.");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="presence" onSubmit={submit}>
      <div className="presence-head">
        <Icon name="eye" />
        <strong>Confirm it's you</strong>
      </div>
      <p className="small muted">
        {reason ?? (
          <>
            Enter your master passphrase to show or copy passwords for the next five minutes. This stops someone using
            your computer while you are away from it. It does not stop software already running on it — for that,
            guard the item.
          </>
        )}
      </p>
      <div className="input-row">
        <input
          type="password"
          autoComplete="current-password"
          value={pass}
          onChange={(e) => setPass(e.target.value)}
          aria-label="Master passphrase"
          autoFocus
          disabled={busy}
        />
        <button type="submit" className="primary" disabled={!pass || busy}>
          {busy ? "Checking…" : "Confirm"}
        </button>
        <button type="button" onClick={onCancel} disabled={busy}>
          Cancel
        </button>
      </div>
      {error && <p className="error">{error}</p>}
    </form>
  );
}
