import { type FormEvent, useCallback, useEffect, useState } from "react";
import { call, passphraseBytes } from "../vault/client";
import { RecoveryKeyCard } from "./RecoveryKeyCard";

// Key management (Part V §4, Part II §8).
//
// Three operations that people confuse, kept visibly distinct because the
// difference matters:
//
//   * **Change passphrase** re-wraps the vault key. Cheap, instant, and nothing
//     else changes. It does retire the recovery key, which is stated here rather
//     than discovered later.
//   * **New recovery key** replaces the old 24 words. The old ones stop working
//     the moment this completes.
//   * **Rotate the vault key** replaces the key everything is encrypted under
//     and re-encrypts every item. This is the one to reach for after a scare.

const MIN_CHARS = 12;

type Pane = "none" | "recovery" | "passphrase" | "rotate";

export function SecuritySettings({ onClose }: { onClose: () => void }) {
  const [state, setState] = useState<{ hasKey: boolean; keyGeneration: number } | null>(null);
  const [pane, setPane] = useState<Pane>("none");
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const [newWords, setNewWords] = useState<{ words: string; title: string } | null>(null);

  const [pass, setPass] = useState("");
  const [confirm, setConfirm] = useState("");
  // Every key operation asks for the current passphrase again, checked in the
  // worker: an unlocked screen left unattended must not be enough.
  const [current, setCurrent] = useState("");

  const refresh = useCallback(async () => {
    try {
      setState(await call("recoveryState", undefined));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  if (newWords) {
    return (
      <RecoveryKeyCard
        words={newWords.words}
        title={newWords.title}
        onDone={() => {
          setNewWords(null);
          void refresh();
        }}
      />
    );
  }

  async function run(name: string, fn: () => Promise<void>) {
    setBusy(name);
    setError(null);
    setNote(null);
    try {
      await fn();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
      await refresh();
    }
  }

  const chars = [...pass.normalize("NFKC")].length;
  const passReady = chars >= MIN_CHARS && pass === confirm && current.length > 0;

  function closePane() {
    setPane("none");
    setPass("");
    setConfirm("");
    setCurrent("");
  }

  function submitRecovery(e: FormEvent) {
    e.preventDefault();
    if (!current) return;
    const bytes = passphraseBytes(current);
    setCurrent("");
    void run("recovery", async () => {
      const out = await call("createRecoveryKey", { passphrase: bytes }, [bytes.buffer]);
      setPane("none");
      setNewWords({ words: out.words, title: state?.hasKey ? "Your new recovery key" : "Your recovery key" });
    });
  }

  function submitPassphrase(e: FormEvent) {
    e.preventDefault();
    if (!passReady) return;
    const bytes = passphraseBytes(pass);
    const was = passphraseBytes(current);
    setPass("");
    setConfirm("");
    setCurrent("");
    void run("passphrase", async () => {
      const out = await call("changePassphrase", { current: was, passphrase: bytes }, [was.buffer, bytes.buffer]);
      setPane("none");
      setNote(
        out.recoveryKeyRetired
          ? "Passphrase changed. Your old recovery key no longer works — issue a new one now."
          : "Passphrase changed.",
      );
    });
  }

  function submitRotation(e: FormEvent) {
    e.preventDefault();
    if (chars < MIN_CHARS) return;
    const bytes = passphraseBytes(pass);
    setPass("");
    setConfirm("");
    void run("rotate", async () => {
      const out = await call("rotateVault", { passphrase: bytes }, [bytes.buffer]);
      setPane("none");
      setNewWords({ words: out.words, title: "Your new recovery key" });
      setNote(`${out.records} item(s) re-encrypted under key generation ${out.keyGeneration}.`);
    });
  }

  return (
    <div className="card narrow settings">
      <h2>Keys and recovery</h2>

      <div className="field">
        <dt>Recovery key</dt>
        <dd>
          {state?.hasKey ? (
            "Set. 24 words, held only by you."
          ) : (
            <strong className="error">None. If you forget your passphrase, this vault cannot be opened.</strong>
          )}
        </dd>
      </div>
      <div className="field">
        <dt>Vault key generation</dt>
        <dd>{state?.keyGeneration ?? "—"}</dd>
      </div>

      {note && <p className="hint warn">{note}</p>}
      {error && <p className="error">{error}</p>}

      {pane === "none" && (
        <div className="row wrap">
          <button
            type="button"
            className={state?.hasKey ? "" : "primary"}
            disabled={busy !== null}
            onClick={() => setPane("recovery")}
          >
            {state?.hasKey ? "Replace recovery key" : "Create a recovery key"}
          </button>
          <button type="button" disabled={busy !== null} onClick={() => setPane("passphrase")}>
            Change passphrase
          </button>
          <button type="button" disabled={busy !== null} onClick={() => setPane("rotate")}>
            Rotate vault key
          </button>
        </div>
      )}

      {pane === "recovery" && (
        <form onSubmit={submitRecovery}>
          <h3>{state?.hasKey ? "Replace your recovery key" : "Create a recovery key"}</h3>
          <p className="muted small">
            You will be shown 24 new words to write down.
            {state?.hasKey && " The words you wrote down before stop working the moment this completes."}
          </p>
          <label>
            Your current passphrase
            <input type="password" autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} autoFocus />
          </label>
          <div className="row wrap">
            <button type="submit" className="primary" disabled={!current || busy !== null}>
              {busy === "recovery" ? "Checking…" : "Show my new recovery key"}
            </button>
            <button type="button" onClick={closePane}>
              Cancel
            </button>
          </div>
        </form>
      )}

      {pane === "passphrase" && (
        <form onSubmit={submitPassphrase}>
          <h3>Change passphrase</h3>
          <p className="muted small">
            Re-wraps the vault key under a new passphrase. Nothing else changes, no item is re-encrypted, and other
            devices are unaffected. Your recovery key is retired by this and must be replaced.
          </p>
          <label>
            Current passphrase
            <input type="password" autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} autoFocus />
          </label>
          <label>
            New passphrase
            <input type="password" autoComplete="new-password" value={pass} onChange={(e) => setPass(e.target.value)} />
          </label>
          <p className="hint">{chars} / {MIN_CHARS}+ characters.</p>
          <label>
            Confirm
            <input type="password" autoComplete="new-password" value={confirm} onChange={(e) => setConfirm(e.target.value)} />
          </label>
          <div className="row wrap">
            <button type="submit" className="primary" disabled={!passReady || busy !== null}>
              {busy === "passphrase" ? "Deriving…" : "Change it"}
            </button>
            <button type="button" onClick={closePane}>
              Cancel
            </button>
          </div>
        </form>
      )}

      {pane === "rotate" && (
        <form onSubmit={submitRotation}>
          <h3>Rotate the vault key</h3>
          <p className="muted small">
            Replaces the key everything is encrypted under and re-encrypts every item. Do this if you think your
            passphrase or recovery key may have been seen. Documents keep their contents — only the small wrapping
            of each one's key moves — so this stays quick even with large files.
          </p>
          <p className="hint warn">
            Your current recovery key stops working and a new one is issued. Every device will need to sync again.
          </p>
          <label>
            Confirm your current passphrase
            <input type="password" autoComplete="current-password" value={pass} onChange={(e) => setPass(e.target.value)} autoFocus />
          </label>
          <div className="row wrap">
            <button type="submit" className="danger" disabled={chars < MIN_CHARS || busy !== null}>
              {busy === "rotate" ? "Re-encrypting…" : "Rotate now"}
            </button>
            <button type="button" onClick={closePane}>
              Cancel
            </button>
          </div>
        </form>
      )}

      <div className="divider" />
      <p className="muted small">
        <strong>If you lose both your passphrase and your recovery key, this vault cannot be opened.</strong> Not by
        us, not by anyone. That is what makes it worth using, and it is why the recovery key is worth writing down.
      </p>

      <button type="button" onClick={onClose}>
        Done
      </button>
    </div>
  );
}
