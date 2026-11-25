import { type FormEvent, useState } from "react";
import type { RecordInput } from "../vault/protocol";
import { Generator } from "./Generator";

interface Initial extends RecordInput {
  id?: string;
}

const EMPTY: RecordInput = { title: "", username: "", password: "", url: "", notes: "", tags: [] };

export function RecordEditor({
  initial,
  onSave,
  onCancel,
}: {
  initial?: Initial;
  onSave: (input: RecordInput) => Promise<void>;
  onCancel: () => void;
}) {
  const start = initial ?? EMPTY;
  const [title, setTitle] = useState(start.title);
  const [username, setUsername] = useState(start.username);
  const [password, setPassword] = useState(start.password);
  const [showPw, setShowPw] = useState(false);
  const [url, setUrl] = useState(start.url);
  const [notes, setNotes] = useState(start.notes);
  const [tags, setTags] = useState(start.tags.join(", "));
  const [genOpen, setGenOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!title.trim()) {
      setError("Title is required.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await onSave({
        title: title.trim(),
        username,
        password,
        url: url.trim(),
        notes,
        tags: tags
          .split(",")
          .map((t) => t.trim())
          .filter(Boolean),
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setBusy(false);
    }
  }

  return (
    <form className="record editor" onSubmit={submit}>
      <h2>{initial ? "Edit password" : "New password"}</h2>

      <label>
        Title
        <input value={title} onChange={(e) => setTitle(e.target.value)} autoFocus maxLength={1024} placeholder="e.g. Gmail, Bank, Netflix" />
      </label>

      <label>
        Username or email
        <input
          value={username}
          onChange={(e) => setUsername(e.target.value)}
          placeholder="you@example.com"
          autoComplete="off"
          spellCheck={false}
          maxLength={1024}
        />
      </label>

      <label>
        Password
        <div className="input-row">
          <input
            // Named on its own: the label also holds the Show and Generate buttons.
            aria-label="Password"
            type={showPw ? "text" : "password"}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="new-password"
            spellCheck={false}
            className="mono"
            maxLength={4096}
          />
          <button type="button" onClick={() => setShowPw((s) => !s)}>
            {showPw ? "Hide" : "Show"}
          </button>
          <button type="button" onClick={() => setGenOpen((g) => !g)}>
            Generate
          </button>
        </div>
      </label>
      {genOpen && (
        <Generator
          onUse={(pw) => {
            setPassword(pw);
            setShowPw(true);
            setGenOpen(false);
          }}
        />
      )}

      <label>
        Website
        <input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://" spellCheck={false} maxLength={2048} />
      </label>

      <label>
        Tags <span className="muted small">(comma separated)</span>
        <input value={tags} onChange={(e) => setTags(e.target.value)} placeholder="e.g. work, banking" />
      </label>

      <label>
        Notes
        <textarea value={notes} onChange={(e) => setNotes(e.target.value)} rows={5} />
      </label>

      {error && <p className="error">{error}</p>}

      <footer className="row">
        <button type="submit" className="primary" disabled={busy}>
          {busy ? "Saving…" : "Save"}
        </button>
        <button type="button" onClick={onCancel} disabled={busy}>
          Cancel
        </button>
      </footer>
    </form>
  );
}
