import { type ChangeEvent, type FormEvent, useRef, useState } from "react";
import { call, passphraseBytes } from "../vault/client";
import { saveLastBackupAt } from "../vault/settings";

// Backups (Part V §6).
//
// The distinction this panel has to make clearly, because people get it wrong
// and lose things: **sync is not a backup.** Sync replicates whatever happens,
// including mistakes. Delete a record and the deletion syncs. Lose the account
// and the copy goes with it. A backup is a point in time that nothing else can
// reach.
//
// The file is sealed with the passphrase you give here, not with the vault key,
// so restoring it needs the file and that passphrase and nothing else — no
// account, no server, no this-browser.

type Stage =
  | { kind: "idle" }
  | { kind: "export" }
  | {
      kind: "restore";
      container: Uint8Array;
      label: {
        backupId: string;
        vaultId: string;
        keyGeneration: number;
        kdfMemoryMib: number;
        relation: "same" | "different" | "none";
      };
    }
  | { kind: "restored"; records: number; files: number; createdAt: number };

const MIN_CHARS = 12;
const CONFIRM_PHRASE = "REPLACE";

export function BackupPanel({ onClose, onRestored }: { onClose: () => void; onRestored: () => void }) {
  const [stage, setStage] = useState<Stage>({ kind: "idle" });
  const [pass, setPass] = useState("");
  const [confirmPass, setConfirmPass] = useState("");
  const [typed, setTyped] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);

  const chars = [...pass.normalize("NFKC")].length;

  function reset() {
    setPass("");
    setConfirmPass("");
    setTyped("");
    setError(null);
  }

  async function runExport(e: FormEvent) {
    e.preventDefault();
    if (chars < MIN_CHARS || pass !== confirmPass) return;
    setBusy("export");
    setError(null);
    const bytes = passphraseBytes(pass);
    reset();
    try {
      const out = await call("backupExport", { passphrase: bytes }, [bytes.buffer]);

      // Handed straight to a download. The bytes are ciphertext; the page is
      // holding something it cannot read, same as everything else it holds.
      const stamp = new Date().toISOString().slice(0, 10);
      const url = URL.createObjectURL(new Blob([out.container as BlobPart], { type: "application/octet-stream" }));
      const a = document.createElement("a");
      a.href = url;
      a.download = `sns-vault-${stamp}.snsbk`;
      a.click();
      URL.revokeObjectURL(url);
      saveLastBackupAt(Date.now());

      setStage({ kind: "idle" });
      setNote(
        `Backup written: ${out.records} password${out.records === 1 ? "" : "s"}, ` +
          `${out.files} document${out.files === 1 ? "" : "s"}. Store it somewhere the vault is not.`,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  }

  async function chooseFile(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    setBusy("describe");
    setError(null);
    setNote(null);
    try {
      const container = new Uint8Array(await file.arrayBuffer());
      // Identified before a passphrase is asked for, so a damaged file is
      // reported as damaged rather than as a wrong passphrase.
      const label = await call("backupDescribe", { container });
      setStage({ kind: "restore", container, label });
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
      if (fileInput.current) fileInput.current.value = "";
    }
  }

  async function runRestore(e: FormEvent) {
    e.preventDefault();
    if (stage.kind !== "restore" || typed !== CONFIRM_PHRASE || !pass) return;
    setBusy("restore");
    setError(null);
    const bytes = passphraseBytes(pass);
    const container = stage.container;
    reset();
    try {
      const out = await call("backupRestore", { container, passphrase: bytes }, [bytes.buffer]);
      setStage({ kind: "restored", ...out });
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setBusy(null);
    }
  }

  if (stage.kind === "restored") {
    return (
      <div className="card narrow settings">
        <h2>Your vault is back</h2>
        <p>
          {stage.records} password{stage.records === 1 ? "" : "s"} and {stage.files} document
          {stage.files === 1 ? "" : "s"} brought back from a backup file saved on {new Date(stage.createdAt).toLocaleString()}.
        </p>
        <p className="muted small">
          Open it with the main password the vault had when this backup file was saved. If the online copy is on, these
          items will be saved online the next time it updates.
        </p>
        <button type="button" className="primary" onClick={onRestored}>
          Continue
        </button>
      </div>
    );
  }

  return (
    <div className="card narrow settings">
      <h2>Backup file</h2>

      <p className="muted small">
        <strong>Why you need one, even with the online copy:</strong> the online copy changes when you change things —
        delete something by mistake and it's gone there too. A backup file is a snapshot that stays exactly as it was
        when you saved it. Keep it on a USB stick or in your email, not only on this computer.
      </p>

      {note && <p className="hint warn">{note}</p>}
      {error && <p className="error">{error}</p>}

      {stage.kind === "idle" && (
        <>
          <div className="row wrap">
            <button type="button" className="primary" disabled={busy !== null} onClick={() => setStage({ kind: "export" })}>
              Save a backup file
            </button>
            <button type="button" disabled={busy !== null} onClick={() => fileInput.current?.click()}>
              {busy === "describe" ? "Reading…" : "Bring back from a backup file"}
            </button>
          </div>
          <input ref={fileInput} type="file" accept=".snsbk" hidden onChange={chooseFile} />
          <p className="muted small">
            The file is locked with a password you choose for it. Without that password, nobody can see what is inside
            — only roughly how big it is.
          </p>
        </>
      )}

      {stage.kind === "export" && (
        <form onSubmit={runExport}>
          <h3>Choose a password for this backup file</h3>
          <p className="muted small">
            You'll need it to open the file later — nothing else can. Using your main password here is fine and means
            one less thing to remember.
          </p>
          <label>
            Backup file password
            <input type="password" autoComplete="new-password" value={pass} onChange={(e) => setPass(e.target.value)} autoFocus />
          </label>
          <p className="hint">
            {chars} of at least {MIN_CHARS} characters.
          </p>
          <label>
            Type it again
            <input type="password" autoComplete="new-password" value={confirmPass} onChange={(e) => setConfirmPass(e.target.value)} />
          </label>
          {confirmPass.length > 0 && pass !== confirmPass && <p className="error">The two don't match yet.</p>}
          <div className="row wrap">
            <button type="submit" className="primary" disabled={chars < MIN_CHARS || pass !== confirmPass || busy !== null}>
              {busy === "export" ? "Saving…" : "Save the file"}
            </button>
            <button type="button" onClick={() => (setStage({ kind: "idle" }), reset())}>
              Cancel
            </button>
          </div>
        </form>
      )}

      {stage.kind === "restore" && (
        <form onSubmit={runRestore}>
          <h3>Bring back this backup file?</h3>
          <div className="field">
            <dt>Made from</dt>
            <dd>
              {stage.label.vaultId.slice(0, 8)}… ·{" "}
              {stage.label.relation === "same" && "this vault"}
              {stage.label.relation === "none" && "nothing is on this device yet"}
              {stage.label.relation === "different" && (
                <strong className="error">a different vault from the one on this device</strong>
              )}
            </dd>
          </div>
          <div className="field">
            <dt>Lock version</dt>
            <dd>{stage.label.keyGeneration}</dd>
          </div>

          <div className="danger-zone">
            <p>
              {stage.label.relation === "none" ? (
                <>
                  <strong>Nothing is on this device yet</strong>, so nothing will be replaced. The backup's contents
                  will be put here.
                </>
              ) : (
                <>
                  <strong>This replaces everything on this device.</strong> Every password and document here now is
                  removed and the backup's contents take their place. The two are not mixed together.
                </>
              )}
            </p>
            <p>
              Type <code>{CONFIRM_PHRASE}</code> to confirm.
            </p>
            <input value={typed} onChange={(e) => setTyped(e.target.value)} aria-label={`Type ${CONFIRM_PHRASE} to confirm`} />
          </div>

          <label>
            Passphrase for the backup file
            <input type="password" autoComplete="current-password" value={pass} onChange={(e) => setPass(e.target.value)} />
          </label>

          <div className="row wrap">
            <button type="submit" className="danger" disabled={typed !== CONFIRM_PHRASE || !pass || busy !== null}>
              {busy === "restore" ? "Restoring…" : "Replace this vault"}
            </button>
            <button type="button" onClick={() => (setStage({ kind: "idle" }), reset())}>
              Cancel
            </button>
          </div>
        </form>
      )}

      <div className="divider" />
      <button type="button" onClick={onClose}>
        Done
      </button>
    </div>
  );
}
