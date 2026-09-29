import { type FormEvent, useCallback, useEffect, useState } from "react";
import { call, passphraseBytes } from "../vault/client";
import { registerPasskey, signInWithPasskey } from "../vault/passkey";
import { accountLabelError, foldLabel, type SyncOutcome, type SyncStatus } from "../vault/protocol";

// Account and synchronisation.
//
// Signing in proves who is talking to the server. It does not unlock the vault
// and never yields a key — the two are separate operations, and a stolen session
// gets ciphertext and nothing else.
//
// There are two ways to prove it, and the difference matters enough to be on the
// screen rather than only in the docs:
//
//   * A **passkey** is bound to this device's authenticator. Nothing about the
//     account can be guessed, because there is nothing to guess.
//   * An **account name and your master passphrase** derive a signing key on the
//     spot. It needs no authenticator and nothing stored, so it reaches the
//     account from any browser — and it is guessable exactly as far as the
//     passphrase is.

type Mode = "passkey" | "name";

export function SyncPanel({ onClose }: { onClose: () => void }) {
  const [status, setStatus] = useState<SyncStatus | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [last, setLast] = useState<SyncOutcome | null>(null);
  const [mode, setMode] = useState<Mode>("name");
  const [label, setLabel] = useState("");
  const [pass, setPass] = useState("");
  const [labelFault, setLabelFault] = useState<string | null>(null);
  const [peers, setPeers] = useState(0);

  const refresh = useCallback(async () => {
    try {
      setStatus(await call("syncState", undefined));
      try {
        const d = await call("deviceState", undefined);
        setPeers(d.roster.filter((r) => r.role === 1 && r.standing === "approved" && r.revokedAt === 0).length);
      } catch {
        setPeers(0);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  // The vault also syncs on its own while open; keep what is shown current.
  useEffect(() => {
    void refresh();
    const t = setInterval(refresh, 5000);
    return () => clearInterval(t);
  }, [refresh]);

  async function run(name: string, fn: () => Promise<void>) {
    setBusy(name);
    setError(null);
    try {
      await fn();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
      await refresh();
    }
  }

  /**
   * The passphrase is converted to bytes and transferred to the worker, which
   * hands it straight to the core to be zeroized. The string in React state is
   * dropped at the same moment; it is the one copy the page cannot wipe itself.
   */
  function submitName(purpose: "accountRegister" | "accountSignIn") {
    return (e: FormEvent) => {
      e.preventDefault();
      const fault = accountLabelError(label);
      setLabelFault(fault);
      if (fault || !pass) return;
      const bytes = passphraseBytes(pass);
      setPass("");
      void run(purpose, async () => {
        await call(purpose, { label: foldLabel(label), passphrase: bytes }, [bytes.buffer]);
      });
    };
  }

  const authed = status?.authenticated ?? false;
  const storageOk = status?.storageOk ?? true;

  return (
    <div className="card narrow settings">
      <h2>Account &amp; sync</h2>

      <p className="muted small">
        Signing in proves who you are to the server. It does not unlock your vault and never sends a key — the
        server stores encrypted bytes it cannot open.
      </p>

      {!storageOk && (
        <div className="danger-zone">
          <p>
            <strong>This browser is not storing anything, so the server copy is the only one that lasts.</strong>{" "}
            Sync still works and is worth doing: what you send is encrypted here first, and signing in on any
            browser with your passphrase brings it back. What is in this tab disappears when the tab closes.
          </p>
        </div>
      )}

      {!authed ? (
        <>
          <div className="row wrap tabs">
            <button type="button" className={mode === "name" ? "primary" : ""} onClick={() => setMode("name")}>
              Account name
            </button>
            <button type="button" className={mode === "passkey" ? "primary" : ""} onClick={() => setMode("passkey")}>
              Passkey
            </button>
          </div>

          {mode === "name" ? (
            <form onSubmit={submitName("accountSignIn")}>
              <label>
                Account name
                <input
                  value={label}
                  autoComplete="username"
                  onChange={(e) => (setLabel(e.target.value), setLabelFault(null))}
                  disabled={busy !== null}
                  placeholder="a name only you need to remember"
                />
              </label>
              {labelFault && <p className="error">{labelFault}</p>}
              <label>
                Master passphrase
                <input
                  type="password"
                  autoComplete="current-password"
                  value={pass}
                  onChange={(e) => setPass(e.target.value)}
                  disabled={busy !== null}
                />
              </label>
              <p className="hint">
                The same passphrase that unlocks this vault. It is never sent: it derives a signing key here, and
                the server only ever sees a signature.
              </p>
              <div className="row wrap">
                <button type="submit" className="primary" disabled={busy !== null || !label || !pass}>
                  {busy === "accountSignIn" ? "Deriving key…" : "Sign in"}
                </button>
                <button
                  type="button"
                  disabled={busy !== null || !label || !pass}
                  onClick={submitName("accountRegister")}
                >
                  {busy === "accountRegister" ? "Creating…" : "Create account"}
                </button>
              </div>
            </form>
          ) : (
            <div className="row wrap">
              <button
                type="button"
                className="primary"
                disabled={busy !== null}
                onClick={() => run("register", registerPasskey)}
              >
                {busy === "register" ? "Waiting for your device…" : "Create account with a passkey"}
              </button>
              <button type="button" disabled={busy !== null} onClick={() => run("login", signInWithPasskey)}>
                {busy === "login" ? "Waiting…" : "Sign in"}
              </button>
            </div>
          )}

          <p className="muted small">
            {mode === "name" ? (
              <>
                <strong>The trade-off:</strong> anyone who steals the server's database can try passphrases against
                your account offline. Argon2id makes each guess expensive, but a weak passphrase is the whole of
                your protection here. A passkey has no such weakness — use one where your device offers it.
              </>
            ) : (
              <>
                <strong>The trade-off:</strong> a passkey lives in this device's authenticator. If you lose the
                device and have no other, the account is not reachable — which is why an account name is offered
                as well.
              </>
            )}
          </p>
        </>
      ) : (
        <>
          <div className="field">
            <dt>Status</dt>
            <dd>Signed in · server cursor {status?.cursor ?? 0}</dd>
          </div>
          <div className="field">
            <dt>Waiting to send</dt>
            <dd>
              {status?.pendingRecords ?? 0} password{status?.pendingRecords === 1 ? "" : "s"},{" "}
              {status?.pendingFiles ?? 0} document{status?.pendingFiles === 1 ? "" : "s"}
            </dd>
          </div>
          <div className="field">
            <dt>Last synced</dt>
            <dd>
              {status?.lastSyncAt ? new Date(status.lastSyncAt).toLocaleString() : "Not yet"}
              <span className="muted"> · syncs by itself every minute while open</span>
            </dd>
          </div>
          {status?.lastError && !error && busy === null && (
            <p className="hint warn">The last sync did not finish: {status.lastError}</p>
          )}

          <div className="row wrap">
            <button
              type="button"
              className="primary"
              disabled={busy !== null}
              onClick={() =>
                run("sync", async () => {
                  await call("syncLink", undefined);
                  setLast(await call("syncNow", undefined));
                })
              }
            >
              {busy === "sync" ? "Syncing…" : "Sync now"}
            </button>
            <button
              type="button"
              disabled={busy !== null}
              onClick={() => run("logout", () => call("signOut", undefined))}
            >
              Sign out
            </button>
          </div>

          {last && (
            <p className="muted small">
              Sent {last.pushed.records + last.pushed.files}, received {last.pulled.records + last.pulled.files}.
              {last.rejected.length > 0 && (
                <strong className="error"> {last.rejected.length} object(s) failed their integrity check.</strong>
              )}
            </p>
          )}
        </>
      )}

      {error && <p className="error">{error}</p>}

      <p className="muted small">
        <strong>What the server can and cannot do:</strong> every sync checks a signed list of everything this
        vault holds, deletions included. An item that is withheld, swapped, or rolled back fails that check and
        sync stops rather than applying it. What a server can still do is refuse to answer — no amount of
        cryptography turns that into service.
      </p>
      {peers >= 2 ? (
        <p className="muted small">
          <strong>{peers} approved devices compare notes.</strong> Each sync checks what the others signed, so a server
          showing them two different histories is caught.
        </p>
      ) : (
        <p className="muted small">
          <strong>With one device, a split view cannot be ruled out.</strong> A server showing two devices two
          different histories is caught by comparing what each one signed. There is nobody to compare with until a
          second device is added.
        </p>
      )}

      <button type="button" onClick={onClose}>
        Done
      </button>
    </div>
  );
}
