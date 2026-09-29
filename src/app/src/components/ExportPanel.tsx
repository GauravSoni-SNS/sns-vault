import { type FormEvent, useState } from "react";
import { call, passphraseBytes } from "../vault/client";

// Plaintext export (Part V §6) — the deliberate escape hatch.
//
// Four gates, all enforced in the worker, not here: the vault is unlocked, the
// passphrase is typed again, a confirmation phrase is typed exactly, and the
// export is recorded in the account's security log. This screen adds the fifth,
// which is plain language about where the file goes and what it means.

const PHRASE = "EXPORT MY VAULT";

export function ExportPanel() {
  const [open, setOpen] = useState(false);
  const [pass, setPass] = useState("");
  const [phrase, setPhrase] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!pass || phrase !== PHRASE) return;
    setBusy(true);
    setError(null);
    const bytes = passphraseBytes(pass);
    setPass("");
    try {
      const out = await call("exportPlaintext", { passphrase: bytes, phrase }, [bytes.buffer]);
      const stamp = new Date().toISOString().slice(0, 10);
      const url = URL.createObjectURL(new Blob([out.json], { type: "application/json" }));
      const a = document.createElement("a");
      a.href = url;
      a.download = `sns-vault-PLAINTEXT-${stamp}.json`;
      a.click();
      URL.revokeObjectURL(url);
      setPhrase("");
      setOpen(false);
      setDone(
        `Exported ${out.count} item${out.count === 1 ? "" : "s"}` +
          (out.guarded ? `, ${out.guarded} of them guarded and exported without their password` : "") +
          ". Delete the file as soon as you have used it.",
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="card">
      <span className="eyebrow">Moving to another password manager?</span>
      <h2>Export as plain text</h2>
      <p className="small muted">
        Unlike a backup, this file is <strong>not encrypted</strong>. Use it only to move your passwords somewhere
        else, then delete it.
      </p>
      {done && <p className="hint warn">{done}</p>}
      {!open ? (
        <button type="button" className="danger-ghost" onClick={() => setOpen(true)}>
          Export as plain text…
        </button>
      ) : (
        <form onSubmit={submit}>
          <div className="danger-zone">
            <p>
              <strong>Every password will be written, readable, to your browser's Downloads folder.</strong> Anyone —
              or any program — that can read that folder can read them. Backups, cloud-synced folders and other
              people using this computer included.
            </p>
            <p className="small">
              Guarded items are exported without their password and notes. Documents are not included.
            </p>
          </div>
          <label>
            Master passphrase
            <input type="password" autoComplete="current-password" value={pass} onChange={(e) => setPass(e.target.value)} />
          </label>
          <label>
            Type <code>{PHRASE}</code> to confirm
            <input value={phrase} onChange={(e) => setPhrase(e.target.value)} autoComplete="off" spellCheck={false} />
          </label>
          {error && <p className="error">{error}</p>}
          <div className="row wrap">
            <button type="submit" className="danger" disabled={busy || !pass || phrase !== PHRASE}>
              {busy ? "Checking…" : "Export unencrypted file"}
            </button>
            <button type="button" onClick={() => (setOpen(false), setPass(""), setPhrase(""))}>
              Cancel
            </button>
          </div>
        </form>
      )}
    </section>
  );
}
