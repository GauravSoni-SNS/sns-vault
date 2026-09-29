import { type ReactNode, useCallback, useEffect, useRef, useState } from "react";
import { BackupPanel } from "../components/BackupPanel";
import { DevicesPanel } from "../components/DevicesPanel";
import { DocumentPane, formatBytes, iconFor } from "../components/DocumentPane";
import { ExportPanel } from "../components/ExportPanel";
import { GuardiansPanel } from "../components/GuardiansPanel";
import { Icon, type IconName, Logo } from "../components/Icon";
import { LockSettings } from "../components/LockSettings";
import { RecordDetail } from "../components/RecordDetail";
import { RecordEditor } from "../components/RecordEditor";
import { SecuritySettings } from "../components/SecuritySettings";
import { SyncPanel } from "../components/SyncPanel";
import { call } from "../vault/client";
import type { FileSummary, RecordInput, RecordView, Summary, UnlockInfo } from "../vault/protocol";

// The unlocked vault.
//
// Three columns: a navigation rail that names every place in the app, a list
// for the section that has one, and the detail. The rail replaced a row of
// terse top-bar buttons ("Keys", "Backup") that made people guess what was
// behind them — every entry now says what it is, and the protection section is
// grouped so it reads as one thing.

type Section = "passwords" | "documents" | "devices" | "guardians" | "keys" | "backup" | "sync" | "settings";

type Pane =
  | { kind: "empty" }
  | { kind: "view"; id: string }
  | { kind: "edit"; id: string }
  | { kind: "new" }
  | { kind: "document"; id: string };

const LIST_SECTIONS: ReadonlySet<Section> = new Set(["passwords", "documents"]);

export function VaultScreen({ info, onLock }: { info: UnlockInfo; onLock: () => void }) {
  const [section, setSection] = useState<Section>("passwords");
  const [query, setQuery] = useState("");
  const [items, setItems] = useState<Summary[]>([]);
  const [files, setFiles] = useState<FileSummary[]>([]);
  const [pane, setPane] = useState<Pane>({ kind: "empty" });
  const [error, setError] = useState<string | null>(null);
  const [importing, setImporting] = useState<string | null>(null);
  const [counts, setCounts] = useState({ passwords: info.count, documents: info.fileCount });
  const [pendingApprovals, setPendingApprovals] = useState(0);
  const fileInput = useRef<HTMLInputElement>(null);

  const reload = useCallback(async (q: string) => {
    try {
      const [records, docs] = await Promise.all([call("search", { query: q }), call("fileList", { query: q })]);
      setItems(records);
      setFiles(docs);
      // An empty query lists everything, so it is the only reliable total.
      if (q.trim() === "") setCounts({ passwords: records.length, documents: docs.length });
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  useEffect(() => {
    void reload(query);
  }, [query, reload]);

  // Pending guardian requests and device enrolments are the two things that can
  // need attention from *this* device while someone is looking at another
  // screen. The rail shows a dot rather than interrupting.
  useEffect(() => {
    let live = true;
    const tick = async () => {
      try {
        const s = await call("attentionState", undefined);
        if (live) setPendingApprovals(s.guardianRequests + s.deviceEnrolments);
      } catch {
        /* not signed in, or no guardians: nothing to show */
      }
    };
    void tick();
    const t = setInterval(tick, 5000);
    return () => {
      live = false;
      clearInterval(t);
    };
  }, []);

  function go(next: Section) {
    setSection(next);
    setError(null);
    if (LIST_SECTIONS.has(next)) setPane({ kind: "empty" });
  }

  async function save(id: string | undefined, input: RecordInput) {
    const r = await call("save", { id, input });
    await reload(query);
    setPane({ kind: "view", id: r.id });
  }

  async function remove(id: string) {
    await call("remove", { id });
    await reload(query);
    setPane({ kind: "empty" });
  }

  async function importFiles(list: FileList | null) {
    if (!list?.length) return;
    setError(null);
    for (const file of Array.from(list)) {
      setImporting(`${file.name} (${formatBytes(file.size)})`);
      try {
        // The File object is transferred to the worker: its plaintext is read,
        // padded, chunked and encrypted there, never in this page.
        const added = await call("fileImport", { file }, [] as Transferable[]);
        await reload(query);
        setSection("documents");
        setPane({ kind: "document", id: added.id });
      } catch (e) {
        setError(`${file.name}: ${e instanceof Error ? e.message : String(e)}`);
      }
    }
    setImporting(null);
    if (fileInput.current) fileInput.current.value = "";
  }

  const hasList = LIST_SECTIONS.has(section);
  const selectedId = pane.kind === "view" || pane.kind === "edit" || pane.kind === "document" ? pane.id : null;
  const selectedFile = pane.kind === "document" ? files.find((f) => f.id === pane.id) : undefined;

  const nav = (s: Section, icon: IconName, label: string, extra?: ReactNode) => (
    <button
      type="button"
      className="rail-item"
      aria-current={section === s ? "page" : undefined}
      onClick={() => go(s)}
      title={label}
    >
      <Icon name={icon} />
      <span className="label">{label}</span>
      {extra}
    </button>
  );

  return (
    <div
      className={["vault", hasList ? "" : "no-list", hasList && pane.kind !== "empty" ? "has-selection" : ""]
        .filter(Boolean)
        .join(" ")}
    >
      <nav className="rail" aria-label="Vault">
        <div className="brand">
          <Logo />
          <span>
            SNS Vault
            <small>Private vault</small>
          </span>
        </div>

        <div className="rail-section">Your vault</div>
        {nav("passwords", "key", "Passwords", <span className="count">{counts.passwords}</span>)}
        {nav("documents", "file", "Documents", <span className="count">{counts.documents}</span>)}

        <div className="rail-section">Protection</div>
        {nav("keys", "lifebuoy", "Recovery & keys")}
        {nav("backup", "archive", "Backups")}
        {nav("guardians", "guardian", "Guardians", pendingApprovals > 0 ? <span className="dot" /> : null)}
        {nav("devices", "devices", "Devices")}

        <div className="rail-section">Account</div>
        {nav("sync", "sync", "Sync")}
        {nav("settings", "gear", "Settings")}

        <div className="rail-foot">
          <div className="meta">Argon2id · {info.kdfMemoryMib} MiB</div>
          <button type="button" className="lock-button" onClick={onLock} title="Lock the vault now">
            <Icon name="lock" />
            <span className="label">Lock vault</span>
          </button>
        </div>
      </nav>

      {hasList && (
        <aside className="sidebar">
          <div className="sidebar-head">
            <div className="title-row">
              <h2>{section === "passwords" ? "Passwords" : "Documents"}</h2>
              {section === "passwords" ? (
                <button type="button" className="primary" onClick={() => setPane({ kind: "new" })}>
                  <Icon name="plus" /> New
                </button>
              ) : (
                <button type="button" className="primary" onClick={() => fileInput.current?.click()}>
                  <Icon name="plus" /> Add
                </button>
              )}
            </div>
            <div className="search">
              <Icon name="search" />
              <input
                type="search"
                placeholder={section === "passwords" ? "Search passwords" : "Search documents"}
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                aria-label="Search vault"
              />
            </div>
            <input ref={fileInput} type="file" multiple hidden onChange={(e) => void importFiles(e.target.files)} />
          </div>

          <ul className="list">
            {section === "passwords" &&
              (items.length === 0 ? (
                <li className="muted empty">{query ? "No passwords match that search." : "No passwords yet."}</li>
              ) : (
                items.map((it) => (
                  <li key={it.id}>
                    <button
                      type="button"
                      className={it.id === selectedId ? "item active" : "item"}
                      onClick={() => setPane({ kind: "view", id: it.id })}
                    >
                      <span className="avatar" aria-hidden>
                        {(it.title.trim()[0] ?? "?").toUpperCase()}
                      </span>
                      <span className="item-text">
                        <span className="item-title">{it.title || "(untitled)"}</span>
                        <span className="item-sub">{it.username || hostOf(it.url) || "—"}</span>
                      </span>
                      {it.guarded && (
                        <span className="seal-mini" title="Guarded item">
                          <Icon name="seal" />
                        </span>
                      )}
                    </button>
                  </li>
                ))
              ))}

            {section === "documents" &&
              (files.length === 0 ? (
                <li className="muted empty">{query ? "No documents match that search." : "No documents yet."}</li>
              ) : (
                files.map((f) => (
                  <li key={f.id}>
                    <button
                      type="button"
                      className={f.id === selectedId ? "item active" : "item"}
                      onClick={() => setPane({ kind: "document", id: f.id })}
                    >
                      <span className="avatar" aria-hidden>
                        {iconFor(f.mimeType)}
                      </span>
                      <span className="item-text">
                        <span className="item-title">{f.filename}</span>
                        <span className="item-sub">{formatBytes(f.byteLength)}</span>
                      </span>
                    </button>
                  </li>
                ))
              ))}
          </ul>
        </aside>
      )}

      <main className="detail">
        {info.failed.length + info.filesFailed.length > 0 && (
          <div className="integrity-warning" role="alert">
            <span>
              <strong>
                {info.failed.length + info.filesFailed.length} stored item(s) failed their integrity check and were
                not loaded.
              </strong>{" "}
              They may be corrupted or have been tampered with. They have been left untouched on disk.
            </span>
          </div>
        )}
        {error && (
          <div className="integrity-warning" role="alert">
            <span>{error}</span>
          </div>
        )}
        {importing && <div className="storage-notice">Encrypting {importing}…</div>}

        {hasList && pane.kind !== "empty" && (
          <button type="button" className="ghost back-to-list" onClick={() => setPane({ kind: "empty" })}>
            <Icon name="arrow-left" /> Back to {section}
          </button>
        )}

        {section === "passwords" && pane.kind === "empty" && (
          <div className="center">
            <Empty
              icon="key"
              title={counts.passwords === 0 ? "Your first password" : "Pick a password"}
              text={
                counts.passwords === 0
                  ? "Store a login here and it is encrypted on this device before it is saved anywhere."
                  : "Choose one from the list, or add a new one."
              }
              action={
                <button type="button" className="primary big" onClick={() => setPane({ kind: "new" })}>
                  <Icon name="plus" /> Add a password
                </button>
              }
            />
          </div>
        )}
        {section === "documents" && pane.kind === "empty" && (
          <div className="center">
            <Empty
              icon="file"
              title={counts.documents === 0 ? "Keep a document safe" : "Pick a document"}
              text="Passports, contracts, statements — each one gets its own key, and its name is encrypted too."
              action={
                <button type="button" className="primary big" onClick={() => fileInput.current?.click()}>
                  <Icon name="plus" /> Add a document
                </button>
              }
            />
          </div>
        )}

        {section === "keys" && (
          <Page>
            <SecuritySettings onClose={() => go("passwords")} />
          </Page>
        )}
        {section === "backup" && (
          <Page>
            <div className="stack">
              <BackupPanel
                onClose={() => go("passwords")}
                // A restore wipes and replaces local storage, so everything this
                // page is holding is now about something that no longer exists.
                // Reloading is the honest way to start again from what is there.
                onRestored={() => window.location.reload()}
              />
              <ExportPanel />
            </div>
          </Page>
        )}
        {section === "guardians" && (
          <Page>
            <GuardiansPanel />
          </Page>
        )}
        {section === "devices" && (
          <Page>
            <DevicesPanel />
          </Page>
        )}
        {section === "sync" && (
          <Page>
            <SyncPanel onClose={() => go("passwords")} />
          </Page>
        )}
        {section === "settings" && (
          <Page>
            <LockSettings onClose={() => go("passwords")} />
          </Page>
        )}

        {pane.kind === "document" &&
          (selectedFile ? (
            <DocumentPane
              key={selectedFile.id}
              file={selectedFile}
              onDeleted={async () => {
                await reload(query);
                setPane({ kind: "empty" });
              }}
            />
          ) : (
            <div className="center muted">Document not found.</div>
          ))}
        {pane.kind === "view" && section === "passwords" && (
          <RecordDetail
            key={pane.id}
            id={pane.id}
            onEdit={() => setPane({ kind: "edit", id: pane.id })}
            onDelete={() => remove(pane.id)}
            onChanged={() => reload(query)}
          />
        )}
        {pane.kind === "edit" && section === "passwords" && (
          <EditLoader id={pane.id} onCancel={() => setPane({ kind: "view", id: pane.id })} onSave={save} />
        )}
        {pane.kind === "new" && section === "passwords" && (
          <RecordEditor onCancel={() => setPane({ kind: "empty" })} onSave={(i) => save(undefined, i)} />
        )}
      </main>
    </div>
  );
}

function Page({ children }: { children: ReactNode }) {
  return <div className="center">{children}</div>;
}

function Empty({ icon, title, text, action }: { icon: IconName; title: string; text: string; action?: ReactNode }) {
  return (
    <div className="empty-state">
      <Icon name={icon} />
      <h2>{title}</h2>
      <p>{text}</p>
      {action}
    </div>
  );
}

/** Fetches the record plus its password (editing needs it) before opening the editor. */
function EditLoader({
  id,
  onCancel,
  onSave,
}: {
  id: string;
  onCancel: () => void;
  onSave: (id: string, input: RecordInput) => Promise<void>;
}) {
  const [initial, setInitial] = useState<{ view: RecordView; password: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    let live = true;
    Promise.all([call("view", { id }), call("reveal", { id })])
      .then(([view, password]) => {
        if (live) setInitial({ view, password });
      })
      .catch((e: unknown) => {
        // A guarded item's password needs a guardian to open, so editing one
        // cannot quietly fetch it. Say so rather than showing an endless spinner.
        if (live) setError(e instanceof Error ? e.message : String(e));
      });
    return () => {
      live = false;
    };
  }, [id]);
  if (error) return <div className="center error">{error}</div>;
  if (!initial) return <div className="center muted">Loading…</div>;
  return (
    <RecordEditor
      initial={{ ...initial.view, password: initial.password }}
      onCancel={onCancel}
      onSave={(input) => onSave(id, input)}
    />
  );
}

export function hostOf(url: string): string {
  try {
    return new URL(url).hostname;
  } catch {
    return "";
  }
}
