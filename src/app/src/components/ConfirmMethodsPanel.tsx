import { type FormEvent, useCallback, useEffect, useState } from "react";
import { biometricAvailable, confirmWithBiometric, setUpBiometric } from "../vault/biometric";
import { call } from "../vault/client";
import { loadPresencePolicy, savePresencePolicy } from "../vault/settings";
import { PRESENCE_REQUIRED } from "../vault/protocol";
import { Icon } from "./Icon";
import { PresencePrompt } from "./PresencePrompt";
import { QrCode } from "./QrCode";

// "Confirm it's you" — how this device checks it is really you before showing
// a password or opening a document.
//
// Face/fingerprint and an authenticator app are faster than typing the master
// passphrase every few minutes, which is the whole point: a check people find
// annoying is a check people switch off. Setting one up, or removing it, needs
// the master passphrase.

interface Methods {
  biometric: boolean;
  authenticator: boolean;
  biometricPossible: boolean;
  gateEnabled: boolean;
}

export function ConfirmMethodsPanel() {
  const [methods, setMethods] = useState<Methods | null>(null);
  const [deviceHasBiometric, setDeviceHasBiometric] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const [retry, setRetry] = useState<(() => Promise<void>) | null>(null);
  const [totp, setTotp] = useState<{ uri: string; secret: string } | null>(null);
  const [code, setCode] = useState("");
  const [showKey, setShowKey] = useState(false);
  const [gate, setGate] = useState(loadPresencePolicy());

  const refresh = useCallback(async () => {
    try {
      setMethods(await call("presenceMethods", undefined));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  useEffect(() => {
    void refresh();
    void biometricAvailable().then(setDeviceHasBiometric);
  }, [refresh]);

  async function run(name: string, fn: () => Promise<void>) {
    setBusy(name);
    setError(null);
    setNote(null);
    try {
      await fn();
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      // Changing how this device protects you needs the passphrase; ask, then carry on.
      if (msg === PRESENCE_REQUIRED) setRetry(() => fn);
      else setError(msg);
    } finally {
      setBusy(null);
      await refresh();
    }
  }

  function setGateEnabled(enabled: boolean) {
    const next = { ...gate, enabled };
    setGate(next);
    savePresencePolicy(next);
    void call("setPresencePolicy", { policy: next }).then(refresh);
  }

  function finishTotp(e: FormEvent) {
    e.preventDefault();
    const digits = code.replace(/\D/g, "");
    if (digits.length !== 6) return;
    void run("totp-finish", async () => {
      await call("authenticatorSetupFinish", { code: digits });
      setTotp(null);
      setCode("");
      setShowKey(false);
      setNote("Authenticator app connected. Next time, type the code from your phone instead of your main password.");
    });
  }

  const canBiometric = deviceHasBiometric && (methods?.biometricPossible ?? false);

  return (
    <div className="stack">
      <section className="card">
        <span className="eyebrow">Confirm it's you</span>
        <h2>Show passwords with your face or a phone code</h2>
        <p className="muted">
          Before a password is shown or a document is opened, SNS Vault checks it's really you. Pick the way that's
          easiest — your main password always works too.
        </p>

        <label className="check">
          <input type="checkbox" checked={gate.enabled} onChange={(e) => setGateEnabled(e.target.checked)} />
          <span>
            <strong>Ask before showing passwords and opening documents</strong> (recommended). After you confirm, you
            won't be asked again for {Math.round(gate.graceMs / 60000) || 1} minute{Math.round(gate.graceMs / 60000) === 1 ? "" : "s"}.
          </span>
        </label>

        {error && <p className="error">{error}</p>}
        {note && <p className="hint ok-text">{note}</p>}
        {retry && (
          <PresencePrompt
            passphraseOnly
            reason="Changing how this device checks it's you needs your main password."
            onConfirmed={() => {
              const fn = retry;
              setRetry(null);
              void run("retry", fn);
            }}
            onCancel={() => setRetry(null)}
          />
        )}

        <ul className="methods">
          {/* -------------------------------------------- face / fingerprint */}
          <li className={methods?.biometric ? "method on" : "method"}>
            <span className="method-icon">
              <Icon name="face" />
            </span>
            <span className="method-body">
              <strong>Face or fingerprint</strong>
              <span>
                {methods?.biometric
                  ? "On for this device. Uses Windows Hello, Touch ID or your phone's face unlock."
                  : canBiometric
                    ? "Use Windows Hello, Touch ID or your phone's face unlock — one look or touch."
                    : methods && !methods.biometricPossible
                      ? "Needs the vault to be opened at its web address (not a numeric address)."
                      : "This device has no face or fingerprint reader the browser can use."}
              </span>
            </span>
            <span className="method-actions">
              {methods?.biometric ? (
                <>
                  <button type="button" disabled={busy !== null} onClick={() => void run("bio-test", async () => {
                    await confirmWithBiometric();
                    setNote("Face or fingerprint works.");
                  })}>
                    Test
                  </button>
                  <button type="button" className="danger-ghost" disabled={busy !== null} onClick={() => void run("bio-remove", () => call("presenceMethodRemove", { kind: "biometric" }))}>
                    Turn off
                  </button>
                </>
              ) : (
                <button
                  type="button"
                  className="primary"
                  disabled={busy !== null || !canBiometric}
                  onClick={() =>
                    void run("bio-setup", async () => {
                      await setUpBiometric();
                      setNote("Face or fingerprint is on. You'll be offered it next time.");
                    })
                  }
                >
                  {busy === "bio-setup" ? "Follow your device's prompt…" : "Turn on"}
                </button>
              )}
            </span>
          </li>

          {/* -------------------------------------------- authenticator app */}
          <li className={methods?.authenticator ? "method on" : "method"}>
            <span className="method-icon">
              <Icon name="phone" />
            </span>
            <span className="method-body">
              <strong>Authenticator app</strong>
              <span>
                {methods?.authenticator
                  ? "On for this device. Type the 6-digit code from your phone."
                  : "Google Authenticator, Microsoft Authenticator, Authy or similar — type the 6-digit code from your phone."}
              </span>
            </span>
            <span className="method-actions">
              {methods?.authenticator ? (
                <button type="button" className="danger-ghost" disabled={busy !== null} onClick={() => void run("totp-remove", () => call("presenceMethodRemove", { kind: "authenticator" }))}>
                  Turn off
                </button>
              ) : (
                !totp && (
                  <button
                    type="button"
                    className="primary"
                    disabled={busy !== null}
                    onClick={() => void run("totp-begin", async () => setTotp(await call("authenticatorSetupBegin", undefined)))}
                  >
                    Connect
                  </button>
                )
              )}
            </span>
          </li>
        </ul>

        {totp && (
          <div className="totp-setup">
            <ol className="steps">
              <li>Open your authenticator app and choose <strong>Add account → Scan a QR code</strong>.</li>
              <li>Point your phone at this code.</li>
              <li>Type the 6-digit code the app shows for <strong>SNS Vault</strong>.</li>
            </ol>
            <div className="totp-grid">
              <QrCode text={totp.uri} label="QR code to add SNS Vault to your authenticator app" />
              <form onSubmit={finishTotp} className="stack">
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
                  <button type="submit" className="primary" disabled={busy !== null || code.replace(/\D/g, "").length !== 6}>
                    {busy === "totp-finish" ? "Checking…" : "Connect app"}
                  </button>
                  <button type="button" onClick={() => (setTotp(null), setCode(""), setShowKey(false))}>
                    Cancel
                  </button>
                </div>
                <button type="button" className="link" onClick={() => setShowKey((s) => !s)}>
                  {showKey ? "Hide the setup key" : "Can't scan? Type a key instead"}
                </button>
                {showKey && (
                  <p className="mono small setup-key" aria-label="Setup key">
                    {totp.secret.match(/.{1,4}/g)?.join(" ")}
                  </p>
                )}
              </form>
            </div>
            <p className="hint">This code connects only to this device. Never share it — anyone with it can make codes.</p>
          </div>
        )}

        <p className="hint">
          Adding a device, a guardian, or changing your keys always asks for your main password — those are
          lasting changes.
        </p>
      </section>
    </div>
  );
}
