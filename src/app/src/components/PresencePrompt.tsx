import { type FormEvent, useEffect, useState } from "react";
import { confirmWithBiometric } from "../vault/biometric";
import { call, passphraseBytes } from "../vault/client";
import { Icon } from "./Icon";

// "Confirm it's you" — the Tier A presence gate (Part IX §2), as a person meets it.
//
// Three ways, offered in the order that is quickest for the person:
//   1. face or fingerprint, when this device has it set up — one tap;
//   2. a six-digit code from their authenticator app, when set up;
//   3. the master passphrase — always there, and the only way for actions that
//      grant lasting trust (`passphraseOnly`).
//
// Every answer is checked in the vault worker, never on this page. The honest
// limit stays on screen: this stops someone using the computer while you are
// away. It does not stop software already running on it — guarded items do that.

type Mode = "biometric" | "code" | "passphrase";

export function PresencePrompt({
  onConfirmed,
  onCancel,
  reason,
  passphraseOnly = false,
}: {
  onConfirmed: () => void;
  onCancel: () => void;
  /** Why we are asking, when it is not to show a password. */
  reason?: string;
  /** Lasting changes (devices, guardians, keys) accept only the passphrase. */
  passphraseOnly?: boolean;
}) {
  const [methods, setMethods] = useState<{ biometric: boolean; authenticator: boolean } | null>(
    passphraseOnly ? { biometric: false, authenticator: false } : null,
  );
  const [mode, setMode] = useState<Mode>("passphrase");
  const [pass, setPass] = useState("");
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (passphraseOnly) return;
    let live = true;
    call("presenceMethods", undefined)
      .then((m) => {
        if (!live) return;
        setMethods(m);
        setMode(m.biometric ? "biometric" : m.authenticator ? "code" : "passphrase");
      })
      .catch(() => live && setMethods({ biometric: false, authenticator: false }));
    return () => {
      live = false;
    };
  }, [passphraseOnly]);

  async function attempt(fn: () => Promise<void>) {
    setBusy(true);
    setError(null);
    try {
      await fn();
      onConfirmed();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  function submitPassphrase(e: FormEvent) {
    e.preventDefault();
    if (!pass || busy) return;
    const bytes = passphraseBytes(pass);
    setPass("");
    void attempt(async () => {
      const { ok } = await call("presenceConfirm", { passphrase: bytes }, [bytes.buffer]);
      if (!ok) throw new Error("That isn't your main password. Check Caps Lock and try again.");
    });
  }

  function submitCode(e: FormEvent) {
    e.preventDefault();
    const digits = code.replace(/\D/g, "");
    if (digits.length !== 6 || busy) return;
    setCode("");
    void attempt(async () => {
      await call("authenticatorConfirm", { code: digits });
    });
  }

  const others: Array<{ mode: Mode; label: string }> = [];
  if (methods?.biometric && mode !== "biometric") others.push({ mode: "biometric", label: "Use face or fingerprint" });
  if (methods?.authenticator && mode !== "code") others.push({ mode: "code", label: "Use a code from my phone" });
  if (mode !== "passphrase") others.push({ mode: "passphrase", label: "Use main password" });

  return (
    <div className="presence" role="dialog" aria-label="Confirm it's you">
      <div className="presence-head">
        <Icon name={mode === "biometric" ? "face" : mode === "code" ? "phone" : "lock"} />
        <strong>Confirm it's you</strong>
      </div>
      <p className="small muted">
        {reason ??
          "Quick check before showing passwords or opening documents. It stops someone using your computer while you're away."}
      </p>

      {methods === null ? (
        <p className="small muted">Loading…</p>
      ) : mode === "biometric" ? (
        <div className="row wrap">
          <button type="button" className="primary big" disabled={busy} onClick={() => void attempt(confirmWithBiometric)} autoFocus>
            <Icon name="face" /> {busy ? "Waiting for your device…" : "Use face or fingerprint"}
          </button>
          <button type="button" onClick={onCancel} disabled={busy}>
            Cancel
          </button>
        </div>
      ) : mode === "code" ? (
        <form onSubmit={submitCode}>
          <label className="small">
            6-digit code from your authenticator app
            <div className="input-row">
              <input
                className="code-input"
                inputMode="numeric"
                autoComplete="one-time-code"
                maxLength={7}
                value={code}
                onChange={(e) => setCode(e.target.value.replace(/[^\d ]/g, ""))}
                placeholder="123 456"
                autoFocus
                disabled={busy}
              />
              <button type="submit" className="primary" disabled={busy || code.replace(/\D/g, "").length !== 6}>
                {busy ? "Checking…" : "Confirm"}
              </button>
              <button type="button" onClick={onCancel} disabled={busy}>
                Cancel
              </button>
            </div>
          </label>
        </form>
      ) : (
        <form onSubmit={submitPassphrase}>
          <div className="input-row">
            <input
              type="password"
              autoComplete="current-password"
              value={pass}
              onChange={(e) => setPass(e.target.value)}
              aria-label="Main password"
              placeholder="Main password"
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
        </form>
      )}

      {error && <p className="error">{error}</p>}

      {others.length > 0 && (
        <div className="presence-alt">
          {others.map((o) => (
            <button
              key={o.mode}
              type="button"
              className="link"
              disabled={busy}
              onClick={() => {
                setError(null);
                setMode(o.mode);
              }}
            >
              {o.label}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
