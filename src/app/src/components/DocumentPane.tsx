import { useEffect, useRef, useState } from "react";
import { call } from "../vault/client";
import { type FileSummary, PRESENCE_REQUIRED } from "../vault/protocol";
import { PresencePrompt } from "./PresencePrompt";

// Decrypted document bytes are rendered from an in-memory blob URL, which is
// revoked as soon as the viewer closes. A browser has no equivalent of the
// desktop build's `snsvault://` handler, so this is the closest available: the
// bytes live in the page only while the document is open, and never touch disk
// unless the user explicitly downloads.

const VIEWABLE_IMAGE = /^image\/(png|jpeg|gif|webp|avif|bmp)$/;
const VIEWABLE_TEXT = /^(text\/|application\/(json|xml|javascript|x-yaml))/;

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

type Viewer =
  | { kind: "none" }
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "image"; url: string }
  | { kind: "pdf"; url: string }
  | { kind: "text"; body: string }
  | { kind: "unsupported" };

export function DocumentPane({ file, onDeleted }: { file: FileSummary; onDeleted: () => void }) {
  const [viewer, setViewer] = useState<Viewer>({ kind: "none" });
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [downloadWarning, setDownloadWarning] = useState(false);
  const [busy, setBusy] = useState(false);
  // Opening shows the contents, so the "confirm it's you" check applies: ask,
  // then carry on with what was being done.
  const [askPresence, setAskPresence] = useState<(() => void) | null>(null);
  const urlRef = useRef<string | null>(null);

  const revoke = () => {
    if (urlRef.current) {
      URL.revokeObjectURL(urlRef.current);
      urlRef.current = null;
    }
  };

  // Close the viewer whenever the selected document changes, and on unmount —
  // a live blob URL is decrypted content sitting in the page.
  useEffect(() => {
    setViewer({ kind: "none" });
    setConfirmDelete(false);
    setDownloadWarning(false);
    return revoke;
  }, [file.id]);

  async function open() {
    setViewer({ kind: "loading" });
    try {
      const doc = await call("fileRead", { id: file.id });
      if (VIEWABLE_TEXT.test(doc.mimeType)) {
        setViewer({ kind: "text", body: new TextDecoder().decode(doc.bytes) });
        return;
      }
      const blob = new Blob([doc.bytes as BlobPart], { type: doc.mimeType });
      revoke();
      const url = URL.createObjectURL(blob);
      urlRef.current = url;
      if (VIEWABLE_IMAGE.test(doc.mimeType)) setViewer({ kind: "image", url });
      else if (doc.mimeType === "application/pdf") setViewer({ kind: "pdf", url });
      else setViewer({ kind: "unsupported" });
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      if (msg === PRESENCE_REQUIRED) {
        setViewer({ kind: "none" });
        setAskPresence(() => () => void open());
      } else setViewer({ kind: "error", message: msg });
    }
  }

  async function download() {
    setBusy(true);
    try {
      const doc = await call("fileRead", { id: file.id });
      const blob = new Blob([doc.bytes as BlobPart], { type: doc.mimeType });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = doc.filename;
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 10_000);
      setDownloadWarning(false);
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      if (msg === PRESENCE_REQUIRED) setAskPresence(() => () => void download());
      else setViewer({ kind: "error", message: msg });
    } finally {
      setBusy(false);
    }
  }

  async function remove() {
    revoke();
    await call("fileRemove", { id: file.id });
    onDeleted();
  }

  return (
    <article className="record">
      <header className="record-head">
        <span className="avatar big" aria-hidden>
          {iconFor(file.mimeType)}
        </span>
        <div>
          <h2>{file.filename}</h2>
          <div className="muted small">
            {file.mimeType || "unknown type"} · {formatBytes(file.byteLength)} · added{" "}
            {new Date(file.createdAt).toLocaleString()}
          </div>
        </div>
      </header>

      <div className="row wrap">
        <button type="button" className="primary" onClick={open} disabled={viewer.kind === "loading"}>
          {viewer.kind === "loading" ? "Decrypting…" : "Open in app"}
        </button>
        <button type="button" onClick={() => setDownloadWarning(true)} disabled={busy}>
          Download
        </button>
        {!confirmDelete ? (
          <button type="button" className="danger-ghost" onClick={() => setConfirmDelete(true)}>
            Delete
          </button>
        ) : (
          <>
            <span className="muted">Delete permanently?</span>
            <button type="button" className="danger" onClick={remove}>
              Yes, delete
            </button>
            <button type="button" onClick={() => setConfirmDelete(false)}>
              Cancel
            </button>
          </>
        )}
      </div>

      {askPresence && (
        <PresencePrompt
          reason="Quick check before opening this document."
          onConfirmed={() => {
            const next = askPresence;
            setAskPresence(null);
            next();
          }}
          onCancel={() => setAskPresence(null)}
        />
      )}

      {downloadWarning && (
        <div className="danger-zone">
          <p>
            <strong>Downloading writes a decrypted copy to your Downloads folder.</strong> It stays there until you
            delete it — the vault cannot remove it, and locking will not clear it. Anything else on this computer can
            read it.
          </p>
          <div className="row">
            <button type="button" onClick={() => setDownloadWarning(false)}>
              Cancel
            </button>
            <button type="button" className="danger" onClick={download} disabled={busy}>
              {busy ? "Decrypting…" : "Download anyway"}
            </button>
          </div>
        </div>
      )}

      {viewer.kind === "error" && <p className="error">{viewer.message}</p>}
      {viewer.kind === "unsupported" && (
        <p className="muted">
          No in-app viewer for this type. Download it to open in another application, with the warning above.
        </p>
      )}
      {viewer.kind === "image" && (
        <div className="doc-view">
          <img src={viewer.url} alt={file.filename} />
        </div>
      )}
      {viewer.kind === "pdf" && (
        <div className="doc-view">
          {/* sandboxed: no scripts, no network, no downloads from inside the document */}
          <iframe src={viewer.url} title={file.filename} sandbox="" />
        </div>
      )}
      {viewer.kind === "text" && (
        <div className="doc-view">
          <pre className="notes">{viewer.body}</pre>
        </div>
      )}

      {viewer.kind !== "none" && viewer.kind !== "loading" && (
        <button
          type="button"
          onClick={() => {
            revoke();
            setViewer({ kind: "none" });
          }}
        >
          Close document
        </button>
      )}
    </article>
  );
}

export function iconFor(mime: string): string {
  if (mime.startsWith("image/")) return "🖼";
  if (mime === "application/pdf") return "📕";
  if (mime.startsWith("video/")) return "🎞";
  if (mime.startsWith("audio/")) return "🎵";
  if (mime.startsWith("text/") || mime.includes("json") || mime.includes("xml")) return "📄";
  if (mime.includes("zip") || mime.includes("compressed")) return "🗜";
  return "📦";
}
