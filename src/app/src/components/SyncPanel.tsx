import { type FormEvent, useCallback, useEffect, useState } from "react";
import { call, passphraseBytes } from "../vault/client";
import { friendly } from "../vault/friendly";
import { SecondStep } from "./SecondStep";
import { registerPasskey, signInWithPasskey } from "../vault/passkey";
import { accountLabelError, emailError, foldLabel, type SyncOutcome, type SyncStatus, TWO_FACTOR_REQUIRED } from "../vault/protocol";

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

export function SyncPanel({
  onClose,
  onSignedInChange,
}: {
  onClose: () => void;
  /** Told whether this vault is signed in, each time the panel refreshes. */
  onSignedInChange?: (signedIn: boolean) => void;
}) {
  const [status, setStatus] = useState<SyncStatus | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [last, setLast] = useState<SyncOutcome | null>(null);
  const [mode, setMode] = useState<Mode>("name");
  const [label, setLabel] = useState("");
  const [pass, setPass] = useState("");
  const [labelFault, setLabelFault] = useState<string | null>(null);
  const [peers, setPeers] = useState(0);
  const [secondStep, setSecondStep] = useState(false);
  // "This vault already has an online copy": a password box of its own for the way out.
  const [choicePass, setChoicePass] = useState("");
  const [confirmNew, setConfirmNew] = useState(false);

  const refresh = useCallback(async () => {
    try {
      const s = await call("syncState", undefined);
      setStatus(s);
      onSignedInChange?.(s.authenticated);
      try {
        const d = await call("deviceState", undefined);
        setPeers(d.roster.filter((r) => r.role === 1 && r.standing === "approved" && r.revokedAt === 0).length);
      } catch {
        setPeers(0);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, [onSignedInChange]);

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
      const msg = e instanceof Error ? e.message : String(e);
      if (msg === TWO_FACTOR_REQUIRED) setSecondStep(true);
      else setError(msg);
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
      // A new account is an email address; signing in still accepts an older name.
      const fault = purpose === "accountRegister" ? emailError(label) : accountLabelError(label);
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
  /** The vault refused a second online copy (vault.worker.ts, guardAccountName). */
  const nameConflict = !authed && error !== null && /already has an online copy|online copy is under the name/.test(error);
  // When the vault remembers its online copy's name, signing in uses that name, not the one typed.
  const knownName = (error?.match(/online copy is under the name "([^"]+)"/) ?? [])[1] ?? null;
  const signInName = knownName ?? label;

  function signInInstead() {
    if (!choicePass || accountLabelError(signInName)) return;
    const bytes = passphraseBytes(choicePass);
    setChoicePass("");
    setConfirmNew(false);
    void run("accountSignIn", async () => {
      await call("accountSignIn", { label: foldLabel(signInName), passphrase: bytes }, [bytes.buffer]);
    });
  }

  function startNewCopy() {
    if (!choicePass || accountLabelError(label)) return;
    // Two copies: one confirms it is you, one makes the new account. Both are zeroized by the core.
    const check = passphraseBytes(choicePass);
    const make = passphraseBytes(choicePass);
    setChoicePass("");
    setConfirmNew(false);
    void run("accountRegister", async () => {
      await call("startNewOnlineCopy", { passphrase: check }, [check.buffer]);
      await call("accountRegister", { label: foldLabel(label), passphrase: make }, [make.buffer]);
    });
  }

  return (
    <div className="card narrow settings">
      <span className="eyebrow">Online copy</span>
      <h2>{authed ? "Your online copy is on" : "Turn on your online copy"}</h2>

      <p className="muted">
        Keeps a locked copy of your vault online, so nothing is lost if this device breaks — and lets you open it on
        your phone or another computer. We only ever hold scrambled data we cannot read.
      </p>

      {!storageOk && (
        <div className="danger-zone">
          <p>
            <strong>This browser isn't keeping anything (private window?), so the online copy is the only one that lasts.</strong>{" "}
            Turn it on: everything is locked here before it is sent, and signing in on any browser with your main
            password brings it back. What is only in this tab disappears when the tab closes.
          </p>
        </div>
      )}

      {!authed && secondStep ? (
        <SecondStep
          onDone={async () => {
            // Learn the signed-in state before leaving this step, so the empty
            // sign-in form never flashes up while the first sync runs.
            await refresh();
            setSecondStep(false);
          }}
          onCancel={() => setSecondStep(false)}
        />
      ) : !authed ? (
        <>
          <div className="row wrap tabs">
            <button type="button" className={mode === "name" ? "primary" : ""} onClick={() => setMode("name")}>
              Use a name (works everywhere)
            </button>
            <button type="button" className={mode === "passkey" ? "primary" : ""} onClick={() => setMode("passkey")}>
              Use a passkey (this device)
            </button>
          </div>

          {mode === "name" ? (
            <form onSubmit={submitName("accountRegister")}>
              <p className="hint">
                <strong>First time?</strong> Type your email and press <em>Turn on online copy</em>. <strong>Already have
                an account?</strong> Type its email and press <em>Sign in</em>.
              </p>
              <label>
                Email
                <input
                  value={label}
                  autoComplete="username"
                  onChange={(e) => (setLabel(e.target.value), setLabelFault(null))}
                  disabled={busy !== null}
                  placeholder="you@example.com"
                />
              </label>
              {labelFault && <p className="error">{labelFault}</p>}
              <label>
                Main password
                <input
                  type="password"
                  autoComplete="current-password"
                  value={pass}
                  onChange={(e) => setPass(e.target.value)}
                  disabled={busy !== null}
                />
              </label>
              <p className="hint">
                The same main password that opens this vault. It is never sent — it only proves it's you.
              </p>
              <div className="row wrap">
                <button type="submit" className="primary" disabled={busy !== null || !label || !pass}>
                  {busy === "accountRegister" ? "Turning it on…" : "Turn on online copy"}
                </button>
                <button type="button" disabled={busy !== null || !label || !pass} onClick={submitName("accountSignIn")}>
                  {busy === "accountSignIn" ? "Signing in…" : "Sign in"}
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
                {busy === "register" ? "Waiting for your device…" : "Turn on with a passkey"}
              </button>
              <button type="button" disabled={busy !== null} onClick={() => run("login", signInWithPasskey)}>
                {busy === "login" ? "Waiting…" : "Sign in"}
              </button>
            </div>
          )}

          <details className="advanced">
            <summary>Name or passkey — which one should I use?</summary>
            <p className="small muted">
              <strong>A name</strong> works from any browser, with nothing to carry. It is exactly as strong as
              your main password: if someone stole our server's data, they could try to guess it. Each guess is made
              deliberately slow, but a long main password is what really protects you.
            </p>
            <p className="small muted">
              <strong>A passkey</strong> can't be guessed at all, but it lives on this device. If you lose the device
              and have no other, you can't reach the account — so keep the name option as well.
            </p>
          </details>
        </>
      ) : (
        <>
          <div className="field">
            <dt>Status</dt>
            <dd>On — your changes are saved online by themselves</dd>
          </div>
          <div className="field">
            <dt>Not saved online yet</dt>
            <dd>
              {status?.pendingRecords ?? 0} password{status?.pendingRecords === 1 ? "" : "s"},{" "}
              {status?.pendingFiles ?? 0} document{status?.pendingFiles === 1 ? "" : "s"}
            </dd>
          </div>
          <div className="field">
            <dt>Last saved online</dt>
            <dd>
              {status?.lastSyncAt ? new Date(status.lastSyncAt).toLocaleString() : "Not yet"}
              <span className="muted"> · saves by itself every minute while open</span>
            </dd>
          </div>
          {status?.lastError && !error && busy === null && (
            <p className="hint warn">The last save didn't finish. {friendly(status.lastError)}</p>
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
              {busy === "sync" ? "Saving…" : "Save online now"}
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
              Sent {last.pushed.records + last.pushed.files} change(s), got {last.pulled.records + last.pulled.files} from your other devices.
              {last.rejected.length > 0 && (
                <strong className="error"> {last.rejected.length} item(s) didn't pass a safety check and were skipped.</strong>
              )}
            </p>
          )}
        </>
      )}

      {error && <p className="error">{error}</p>}
      {nameConflict && (
        <div className="choice-box">
          <strong>What would you like to do?</strong>
          <p className="small">
            {knownName ? (
              <>
                This vault's online copy is called <b>{knownName}</b>. Sign in with it — this is almost always right.
              </>
            ) : (
              <>
                <b>Sign in</b> with the name you used before — this is almost always right. If you have forgotten it, you
                can start a new online copy instead.
              </>
            )}
          </p>
          <label>
            Main password
            <input type="password" autoComplete="current-password" value={choicePass} onChange={(e) => setChoicePass(e.target.value)} disabled={busy !== null} />
          </label>
          <div className="row wrap">
            <button type="button" className="primary" disabled={busy !== null || !choicePass || !signInName} onClick={signInInstead}>
              {busy === "accountSignIn" ? "Signing in…" : `Sign in as "${signInName || "…"}"`}
            </button>
            <button type="button" className="danger-ghost" disabled={busy !== null} onClick={() => setConfirmNew(true)}>
              Start a new online copy instead
            </button>
          </div>
          {confirmNew && (
            <div className="danger-zone">
              <p>
                <strong>Start a new online copy named "{label}"?</strong> Everything on this device stays and is copied to
                the new online copy. The old online copy will no longer be used by this vault, and other devices still
                using it will not see changes made here.
              </p>
              <div className="row wrap">
                <button type="button" className="danger" disabled={busy !== null || !choicePass || !label} onClick={startNewCopy}>
                  {busy === "accountRegister" ? "Starting…" : "Yes, start a new online copy"}
                </button>
                <button type="button" onClick={() => setConfirmNew(false)}>
                  Cancel
                </button>
              </div>
            </div>
          )}
        </div>
      )}

      <details className="advanced">
        <summary>Could the server cheat? (details)</summary>
        <p className="muted small">
          Every save checks a signed list of everything your vault holds, deletions included. If anything is held back,
          swapped or rolled back, the check fails and saving stops instead of accepting it. What a server can still do is
          stop answering — no encryption can force it to.
        </p>
        {peers >= 2 ? (
          <p className="muted small">
            <strong>{peers} of your devices compare notes</strong> every time they save, so a server showing them two different
            histories is caught.
          </p>
        ) : (
          <p className="muted small">
            <strong>With one device, there is nothing to compare against.</strong> Once you add a second device, each
            one checks what the other saw, so a server showing them different histories is caught.
          </p>
        )}
        {authed && <p className="muted small">Technical: server position {status?.cursor ?? 0}</p>}
      </details>

      <button type="button" onClick={onClose}>
        Done
      </button>
    </div>
  );
}
