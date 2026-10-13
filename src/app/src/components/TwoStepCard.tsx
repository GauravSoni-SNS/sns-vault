import { type FormEvent, useCallback, useEffect, useState } from "react";
import { call } from "../vault/client";
import { PRESENCE_REQUIRED } from "../vault/protocol";
import { PresencePrompt } from "./PresencePrompt";
import { QrCode } from "./QrCode";

// Two-step sign-in for the account.
//
// With it on, signing in with your account name needs your passphrase AND a
// code from your phone. Someone who learns your passphrase still cannot sign in
// to your account and download your (encrypted) vault from another computer.
//
// Turning it on gives ten one-time recovery codes, shown once. Turning it off
// needs a current code, so a stolen session cannot remove it.

export function TwoStepCard() {
  const [status, setStatus] = useState<{ enabled: boolean; recoveryCodesLeft: number } | null>(null);
  const [setup, setSetup] = useState<{ secret: string; uri: string } | null>(null);
  const [codes, setCodes] = useState<string[] | null>(null);
  const [saved, setSaved] = useState(false);
  const [code, setCode] = useState("");
  const [turningOff, setTurningOff] = useState(false);
  const [showKey, setShowKey] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [retry, setRetry] = useState<(() => Promise<void>) | null>(null);

  const refresh = useCallback(async () => {
    try {
      setStatus(await call("accountTwoFactorStatus", undefined));
    } catch {
      setStatus(null);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  async function run(fn: () => Promise<void>) {
    setBusy(true);
    setError(null);
    try {
      await fn();
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      if (msg === PRESENCE_REQUIRED) setRetry(() => fn);
      else setError(msg);
    } finally {
      setBusy(false);
      await refresh();
    }
  }

  function enable(e: FormEvent) {
    e.preventDefault();
    const digits = code.replace(/\D/g, "");
    if (digits.length !== 6) return;
    void run(async () => {
      const out = await call("accountTwoFactorEnable", { code: digits });
      setSetup(null);
      setCode("");
      setCodes(out.recoveryCodes);
    });
  }

  function disable(e: FormEvent) {
    e.preventDefault();
    if (code.trim().length < 6) return;
    void run(async () => {
      await call("accountTwoFactorDisable", { code: code.trim() });
      setCode("");
      setTurningOff(false);
    });
  }

  function downloadCodes() {
    if (!codes) return;
    const text =
      "SNS Vault — account recovery codes\n" +
      "Each works once, in place of a code from your authenticator app.\n\n" +
      codes.join("\n") +
      "\n";
    const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = "sns-vault-recovery-codes.txt";
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 5_000);
  }

  if (status === null) return null;

  return (
    <section className="card narrow settings">
      <span className="eyebrow">Account protection</span>
      <h2>Two-step sign-in</h2>
      <p className="muted">
        {status.enabled
          ? "On. Signing in on a new device needs your email, your main password and a code from your phone."
          : "Ask for a code from your phone as well as your main password when you sign in on a new device. Someone who learns your main password still can't get into your account."}
      </p>

      {error && <p className="error">{error}</p>}
      {retry && (
        <PresencePrompt
          passphraseOnly
          reason="Changing how your account signs in needs your main password."
          onConfirmed={() => {
            const fn = retry;
            setRetry(null);
            void run(fn);
          }}
          onCancel={() => setRetry(null)}
        />
      )}

      {codes ? (
        <div className="recovery-codes">
          <p>
            <strong>Save these recovery codes now.</strong> Each works once if you lose your phone. They will not be
            shown again.
          </p>
          <ol className="code-list">
            {codes.map((c) => (
              <li key={c} className="mono">
                {c}
              </li>
            ))}
          </ol>
          <div className="row wrap">
            <button type="button" onClick={downloadCodes}>
              Download as a text file
            </button>
          </div>
          <label className="check">
            <input type="checkbox" checked={saved} onChange={(e) => setSaved(e.target.checked)} />
            <span>I've saved them somewhere safe (not only on this computer).</span>
          </label>
          <button type="button" className="primary" disabled={!saved} onClick={() => (setCodes(null), setSaved(false))}>
            Done
          </button>
        </div>
      ) : status.enabled ? (
        <>
          <p className="small muted">{status.recoveryCodesLeft} recovery codes left.</p>
          {!turningOff ? (
            <button type="button" className="danger-ghost" onClick={() => setTurningOff(true)} disabled={busy}>
              Turn off two-step sign-in
            </button>
          ) : (
            <form onSubmit={disable} className="stack">
              <label>
                Code from your app (or a recovery code)
                <input className="code-input" value={code} onChange={(e) => setCode(e.target.value)} maxLength={14} autoFocus />
              </label>
              <div className="row wrap">
                <button type="submit" className="danger" disabled={busy || code.trim().length < 6}>
                  {busy ? "Checking…" : "Turn off"}
                </button>
                <button type="button" onClick={() => (setTurningOff(false), setCode(""))}>
                  Cancel
                </button>
              </div>
            </form>
          )}
        </>
      ) : setup ? (
        <div className="totp-setup">
          <ol className="steps">
            <li>Open your authenticator app and choose <strong>Add account → Scan a QR code</strong>.</li>
            <li>Point your phone at this code.</li>
            <li>Type the 6-digit code the app shows for <strong>SNS Vault</strong>.</li>
          </ol>
          <div className="totp-grid">
            <QrCode text={setup.uri} label="QR code to add your SNS Vault account to your authenticator app" />
            <form onSubmit={enable} className="stack">
              <label>
                Code from the app
                <input
                  className="code-input"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  maxLength={7}
                  value={code}
                  onChange={(e) => setCode(e.target.value.replace(/[^\d ]/g, ""))}
                  placeholder="123 456"
                  autoFocus
                />
              </label>
              <div className="row wrap">
                <button type="submit" className="primary" disabled={busy || code.replace(/\D/g, "").length !== 6}>
                  {busy ? "Checking…" : "Turn on"}
                </button>
                <button type="button" onClick={() => (setSetup(null), setCode(""), setShowKey(false))}>
                  Cancel
                </button>
              </div>
              <button type="button" className="link" onClick={() => setShowKey((s) => !s)}>
                {showKey ? "Hide the setup key" : "Can't scan? Type a key instead"}
              </button>
              {showKey && <p className="mono small setup-key">{setup.secret.match(/.{1,4}/g)?.join(" ")}</p>}
            </form>
          </div>
        </div>
      ) : (
        <button type="button" className="primary" disabled={busy} onClick={() => void run(async () => setSetup(await call("accountTwoFactorSetup", undefined)))}>
          Turn on two-step sign-in
        </button>
      )}
    </section>
  );
}
