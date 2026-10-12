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
          ? "Main password changed. Your old backup words no longer work — get new ones now."
          : "Main password changed.",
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
      setNote(`Done — all ${out.records} item(s) now have new locks. Write down your new backup words.`);
    });
  }

  return (
    <div className="card narrow settings">
      <h2>Backup words and main password</h2>

      <div className="field">
        <dt>Backup words</dt>
        <dd>
          {state?.hasKey ? (
            "Done. You have 24 backup words — keep the paper safe."
          ) : (
            <strong className="error">Not made yet. If you forget your main password, nobody can open this vault. Make them now.</strong>
          )}
        </dd>
      </div>
      <div className="field">
        <dt>Lock version</dt>
        <dd className="muted">{state?.keyGeneration ?? "—"} (goes up each time you change all the locks)</dd>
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
            {state?.hasKey ? "Get new backup words" : "Get my backup words"}
          </button>
          <button type="button" disabled={busy !== null} onClick={() => setPane("passphrase")}>
            Change main password
          </button>
          <button type="button" disabled={busy !== null} onClick={() => setPane("rotate")}>
            Change all the locks
          </button>
        </div>
      )}

      {pane === "recovery" && (
        <form onSubmit={submitRecovery}>
          <h3>{state?.hasKey ? "Get new backup words" : "Get your backup words"}</h3>
          <p className="muted small">
            You'll see 24 words. Write them on paper, in order, and keep the paper somewhere safe — not on this computer.
            {state?.hasKey && " Your old words stop working as soon as this is done."}
          </p>
          <label>
            Your current main password
            <input type="password" autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} autoFocus />
          </label>
          <div className="row wrap">
            <button type="submit" className="primary" disabled={!current || busy !== null}>
              {busy === "recovery" ? "Checking…" : "Show my new backup words"}
            </button>
            <button type="button" onClick={closePane}>
              Cancel
            </button>
          </div>
        </form>
      )}

      {pane === "passphrase" && (
        <form onSubmit={submitPassphrase}>
          <h3>Change main password</h3>
          <p className="muted small">
            Your passwords and documents stay exactly as they are. Afterwards, get new backup words — the old ones stop
            working when the main password changes.
          </p>
          <label>
            Current main password
            <input type="password" autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} autoFocus />
          </label>
          <label>
            New main password
            <input type="password" autoComplete="new-password" value={pass} onChange={(e) => setPass(e.target.value)} />
          </label>
          <p className="hint">{chars} of at least {MIN_CHARS} characters.</p>
          <label>
            Type the new one again
            <input type="password" autoComplete="new-password" value={confirm} onChange={(e) => setConfirm(e.target.value)} />
          </label>
          <div className="row wrap">
            <button type="submit" className="primary" disabled={!passReady || busy !== null}>
              {busy === "passphrase" ? "Saving…" : "Change it"}
            </button>
            <button type="button" onClick={closePane}>
              Cancel
            </button>
          </div>
        </form>
      )}

      {pane === "rotate" && (
        <form onSubmit={submitRotation}>
          <h3>Change all the locks</h3>
          <p className="muted small">
            Puts a brand-new lock on everything in your vault. Do this if you think someone may have seen your main
            password or your backup words. It only takes a moment, even with big documents.
          </p>
          <p className="hint warn">
            Your current backup words stop working and you get new ones. Your other devices will update the next time they
            open.
          </p>
          <label>
            Confirm your current main password
            <input type="password" autoComplete="current-password" value={pass} onChange={(e) => setPass(e.target.value)} autoFocus />
          </label>
          <div className="row wrap">
            <button type="submit" className="danger" disabled={chars < MIN_CHARS || busy !== null}>
              {busy === "rotate" ? "Changing the locks…" : "Change all the locks"}
            </button>
            <button type="button" onClick={closePane}>
              Cancel
            </button>
          </div>
        </form>
      )}

      <div className="divider" />
      <p className="muted small">
        <strong>If you lose both your main password and your backup words, this vault cannot be opened.</strong> Not by
        us, not by anyone. That's what keeps it private — and why the backup words are worth writing down.
      </p>

      <button type="button" onClick={onClose}>
        Done
      </button>
    </div>
  );
}
