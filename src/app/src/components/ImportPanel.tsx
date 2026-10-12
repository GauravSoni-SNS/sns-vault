import { useRef, useState } from "react";
import { call } from "../vault/client";
import { ImportError, type ImportPlan, planImport } from "../vault/importCsv";
import type { Summary } from "../vault/protocol";
import { Icon } from "./Icon";

// Bring passwords in from Chrome, Edge, Firefox, Safari, Bitwarden, LastPass
// or 1Password, from the CSV file each of them can export.
//
// Three screens: how to get the file, what was found (nothing saved yet), and
// done — with a reminder to delete the export, which is NOT locked.

export function ImportPanel({ onDone }: { onDone: () => void }) {
  const fileInput = useRef<HTMLInputElement>(null);
  const [plan, setPlan] = useState<ImportPlan | null>(null);
  const [fileName, setFileName] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [progress, setProgress] = useState<number | null>(null);
  const [added, setAdded] = useState<number | null>(null);

  async function choose(list: FileList | null) {
    const file = list?.[0];
    if (fileInput.current) fileInput.current.value = "";
    if (!file) return;
    setError(null);
    setPlan(null);
    try {
      if (file.size > 20 * 1024 * 1024) throw new ImportError("That file is too big to be a password export.");
      setFileName(file.name);
      // Compare with everything in the vault, not just what a search is showing.
      const existing: Summary[] = await call("search", { query: "" });
      setPlan(planImport(await file.text(), existing));
    } catch (e) {
      setError(e instanceof ImportError ? e.message : "That file couldn't be read. Choose the .csv file you exported.");
    }
  }

  async function addAll() {
    if (!plan) return;
    setError(null);
    let done = 0;
    setProgress(0);
    try {
      for (const input of plan.toAdd) {
        await call("save", { id: undefined, input });
        done++;
        setProgress(done);
      }
      setAdded(done);
      setPlan(null);
    } catch (e) {
      setError(`${done} added, then it stopped: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setProgress(null);
    }
  }

  if (added !== null) {
    return (
      <div className="card narrow settings">
        <span className="eyebrow">Import</span>
        <h2>
          <Icon name="check" /> {added} login{added === 1 ? "" : "s"} added
        </h2>
        <div className="danger-zone">
          <p>
            <strong>Now delete the file you exported ({fileName || "the .csv file"}).</strong> It isn't locked — anyone
            who opens it can read every password in it. Delete it, then empty the Recycle Bin / Trash.
          </p>
        </div>
        <p className="muted small">
          Also consider turning off "Save passwords" in your old browser or app, so new passwords are only kept here.
        </p>
        <button type="button" className="primary" onClick={onDone}>
          Done
        </button>
      </div>
    );
  }

  return (
    <div className="card narrow settings">
      <span className="eyebrow">Import</span>
      <h2>Bring your passwords from another app</h2>
      <p className="muted">
        Move all your saved passwords from Chrome, Edge, Firefox, Safari, Bitwarden, LastPass or 1Password in one go.
      </p>

      {!plan && (
        <>
          <details className="advanced" open>
            <summary>How to get the file from Chrome or Edge</summary>
            <ol className="steps small">
              <li>
                In Chrome, open <strong>Settings → Autofill and passwords → Google Password Manager → Settings</strong>{" "}
                (in Edge: <strong>Settings → Passwords</strong>).
              </li>
              <li>
                Choose <strong>Export passwords</strong> and save the file.
              </li>
              <li>Come back here and choose that file below.</li>
            </ol>
          </details>
          <details className="advanced">
            <summary>Firefox, Safari or another password app</summary>
            <p className="small muted">
              Look for <strong>Export</strong> in its settings and choose the <strong>CSV</strong> format. Firefox:
              Passwords → ⋯ → Export. Safari (Mac): File → Export → Passwords.
            </p>
          </details>
          <input ref={fileInput} type="file" accept=".csv,text/csv" hidden onChange={(e) => void choose(e.target.files)} />
          <div className="row wrap">
            <button type="button" className="primary big" onClick={() => fileInput.current?.click()}>
              <Icon name="file" /> Choose the exported file
            </button>
            <button type="button" onClick={onDone}>
              Cancel
            </button>
          </div>
          <p className="hint">The file is read here on this device. It is never uploaded.</p>
        </>
      )}

      {plan && (
        <>
          <div className="field">
            <dt>From</dt>
            <dd>
              {plan.source} · {fileName}
            </dd>
          </div>
          <div className="field">
            <dt>New logins to add</dt>
            <dd>
              <strong>{plan.toAdd.length}</strong>
            </dd>
          </div>
          {plan.alreadySaved > 0 && (
            <div className="field">
              <dt>Already in your vault</dt>
              <dd>{plan.alreadySaved} — left as they are</dd>
            </div>
          )}
          {plan.duplicates > 0 && (
            <div className="field">
              <dt>Listed twice in the file</dt>
              <dd>{plan.duplicates} — added once</dd>
            </div>
          )}
          {plan.skipped > 0 && (
            <div className="field">
              <dt>Skipped</dt>
              <dd>{plan.skipped} — no password (notes, cards or empty rows)</dd>
            </div>
          )}
          <div className="row wrap">
            <button
              type="button"
              className="primary big"
              disabled={plan.toAdd.length === 0 || progress !== null}
              onClick={() => void addAll()}
            >
              {progress !== null
                ? `Adding… ${progress} of ${plan.toAdd.length}`
                : plan.toAdd.length === 0
                  ? "Nothing new to add"
                  : `Add ${plan.toAdd.length} login${plan.toAdd.length === 1 ? "" : "s"}`}
            </button>
            <button type="button" disabled={progress !== null} onClick={() => setPlan(null)}>
              Choose another file
            </button>
          </div>
        </>
      )}

      {error && <p className="error">{error}</p>}
    </div>
  );
}
