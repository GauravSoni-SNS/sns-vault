import { type ReactNode, useCallback, useEffect, useRef, useState } from "react";
import { BackupPanel } from "../components/BackupPanel";
import { ConfirmMethodsPanel } from "../components/ConfirmMethodsPanel";
import { DevicesPanel } from "../components/DevicesPanel";
import { DocumentPane, formatBytes, iconFor } from "../components/DocumentPane";
import { ExportPanel } from "../components/ExportPanel";
import { GuardiansPanel } from "../components/GuardiansPanel";
import { HelpPanel } from "../components/HelpPanel";
import { OrgPanel } from "../components/OrgPanel";
import { HealthPanel } from "../components/HealthPanel";
import { ImportPanel } from "../components/ImportPanel";
import { Icon, type IconName, Logo } from "../components/Icon";
import { LockSettings } from "../components/LockSettings";
import { PresencePrompt } from "../components/PresencePrompt";
import { RecordDetail } from "../components/RecordDetail";
import { RecordEditor } from "../components/RecordEditor";
import { SAFETY_TITLES, SafetyPanel, type SafetyPlace } from "../components/SafetyPanel";
import { StaySafeBar } from "../components/StaySafe";
import { SecuritySettings } from "../components/SecuritySettings";
import { SyncPanel } from "../components/SyncPanel";
import { TwoStepCard } from "../components/TwoStepCard";
import { call, onEvent } from "../vault/client";
import { friendly } from "../vault/friendly";
import { fillConfirmDone, finishPendingSaves, onFillConfirmNeeded } from "../vault/extension-bridge";
import { type FileSummary, PRESENCE_REQUIRED, type RecordInput, type RecordView, type Summary, type UnlockInfo } from "../vault/protocol";

// The unlocked vault.
//
// Three columns: a navigation rail that names every place in the app, a list
// for the section that has one, and the detail. The rail replaced a row of
// terse top-bar buttons ("Keys", "Backup") that made people guess what was
// behind them — every entry now says what it is, and the protection section is
// grouped so it reads as one thing.

type Section = "passwords" | "documents" | "safety" | SafetyPlace | "team" | "help";

/**
 * Everything about keeping the vault safe lives under one "Safety" entry: a
 * plain list (SafetyPanel) where each line says what it is for, opening one
 * place at a time with a way back. It replaced a row of six tabs whose names
 * ("Guardians", "Recovery key", "Account") meant nothing to someone new.
 */
const SAFETY: ReadonlySet<Section> = new Set<Section>([
  "safety",
  "keys",
  "sync",
  "backup",
  "health",
  "confirm",
  "settings",
  "devices",
  "guardians",
]);

type Pane =
  | { kind: "empty" }
  | { kind: "view"; id: string; copy?: boolean }
  | { kind: "edit"; id: string }
  | { kind: "new" }
  | { kind: "import" }
  | { kind: "document"; id: string };

const LIST_SECTIONS: ReadonlySet<Section> = new Set(["passwords", "documents"]);

export function VaultScreen({ info, onLock }: { info: UnlockInfo; onLock: () => void }) {
  // Home first: it is where someone new learns what to do next, and where
  // everyone else sees at a glance that nothing needs them.
  // New flow (2026-10-13): the vault opens on your passwords.
  const [section, setSection] = useState<Section>("passwords");
  // An organisation invitation link (#join=<token>) opens Team with the invitation.
  const [joinToken, setJoinToken] = useState<string | null>(() => {
    const m = /[#&]join=([^&]+)/.exec(location.hash);
    return m ? decodeURIComponent(m[1]!) : null;
  });
  useEffect(() => {
    if (joinToken) setSection("team");
  }, [joinToken]);
  // Two-step sign-in is an account setting: shown only once this vault is signed in.
  const [signedIn, setSignedIn] = useState(false);
  const [query, setQuery] = useState("");
  const [items, setItems] = useState<Summary[]>([]);
  const [files, setFiles] = useState<FileSummary[]>([]);
  const [pane, setPane] = useState<Pane>({ kind: "empty" });
  const [error, setError] = useState<string | null>(null);
  const [importing, setImporting] = useState<string | null>(null);
  const [counts, setCounts] = useState({ passwords: info.count, documents: info.fileCount });
  const [pendingApprovals, setPendingApprovals] = useState(0);
  // Devices this one just added automatically: never silent (devices.ts).
  const [newDevices, setNewDevices] = useState<Array<{ platform: string; at: number }>>([]);
  const [savedNote, setSavedNote] = useState<string | null>(null);
  // In the extension: a website asked to fill a login while "confirm it's you" was due.
  const [fillConfirm, setFillConfirm] = useState<string | null>(null);
  useEffect(() => onFillConfirmNeeded((site) => setFillConfirm(site)), []);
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

  // A background sync brought in changes from another device: show them.
  useEffect(() => onEvent((e) => e.event === "changed" && void reload(query)), [query, reload]);

  // In the browser extension: logins the person pressed Save on while the
  // vault was locked are saved now that it is open.
  useEffect(() => {
    void finishPendingSaves().then(async (sites) => {
      if (sites.length === 0) return;
      setSavedNote(`Saved your login for ${sites.join(", ")}.`);
      await reload("");
    });
  }, [reload]);

  // Pending guardian requests and device enrolments are the two things that can
  // need attention from *this* device while someone is looking at another
  // screen. The rail shows a dot rather than interrupting.
  useEffect(() => {
    let live = true;
    const tick = async () => {
      try {
        const s = await call("attentionState", undefined);
        if (live) {
          setPendingApprovals(s.guardianRequests + s.deviceEnrolments);
          setNewDevices(s.newDevices);
        }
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
    try {
      await call("remove", { id });
    } catch (e) {
      setError(friendly(e instanceof Error ? e.message : String(e)));
      return;
    }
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
      aria-current={section === s || (s === "safety" && SAFETY.has(section)) ? "page" : undefined}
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
      {/* Always mounted, so "Add a document" works from anywhere in the vault. */}
      <input ref={fileInput} type="file" multiple hidden onChange={(e) => void importFiles(e.target.files)} />
      <nav className="rail" aria-label="Vault">
        <div className="brand">
          <Logo />
          <span>
            SNS Vault
            <small>Private vault</small>
          </span>
        </div>

        {nav("passwords", "key", "Passwords", <span className="count">{counts.passwords}</span>)}
        {nav("documents", "file", "Documents", <span className="count">{counts.documents}</span>)}
        {nav("safety", "shield", "Safety", pendingApprovals > 0 ? <span className="dot" /> : null)}
        {nav("team", "team", "Team")}
        {nav("help", "help", "Help")}

        <div className="rail-foot">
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
                <div className="row">
                  <button type="button" onClick={() => setPane({ kind: "import" })} title="Bring passwords from Chrome or another app">
                    Import
                  </button>
                  <button type="button" className="primary" onClick={() => setPane({ kind: "new" })}>
                    <Icon name="plus" /> New
                  </button>
                </div>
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
          </div>

          <ul className="list">
            {section === "passwords" &&
              (items.length === 0 ? (
                <li className="muted empty">{query ? "No passwords match that search." : "No passwords yet."}</li>
              ) : (
                items.map((it) => (
                  <li key={it.id} className="row-with-action">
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
                    {!it.guarded && (
                      <button
                        type="button"
                        className="quick-copy"
                        title={`Copy password for ${it.title || "this item"}`}
                        aria-label={`Copy password for ${it.title || "this item"}`}
                        onClick={() => setPane({ kind: "view", id: it.id, copy: true })}
                      >
                        <Icon name="copy" />
                      </button>
                    )}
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
                {info.failed.length + info.filesFailed.length} item(s) couldn't be opened safely, so they are hidden for now.
              </strong>{" "}
              They may be damaged, or someone may have changed them. Nothing was deleted. If this keeps happening, bring your vault back from a backup file.
            </span>
          </div>
        )}
        {error && (
          <div className="integrity-warning" role="alert">
            <span>{error}</span>
          </div>
        )}
        {importing && <div className="storage-notice">Locking and saving {importing}…</div>}
        {newDevices.length > 0 && (
          <div className="new-device-notice" role="status">
            <span>
              <strong>New device added to your vault:</strong>{" "}
              {newDevices
                .map((d) => `${d.platform === "web" ? "a browser or the extension" : d.platform}, ${new Date(d.at).toLocaleString()}`)
                .join("; ")}
              . It signed in with your name and main password. Not you? Remove it and change your main password.
            </span>
            <span className="row">
              <button type="button" className="ghost" onClick={() => go("devices")}>
                Check my devices
              </button>
              <button
                type="button"
                className="ghost"
                onClick={() => void call("dismissNewDevices", undefined).then(() => setNewDevices([]))}
              >
                That was me
              </button>
            </span>
          </div>
        )}
        {fillConfirm && (
          <div className="card narrow" style={{ margin: "16px auto" }}>
            <PresencePrompt
              reason={`${fillConfirm} wants to fill in your login. Confirm it's you first.`}
              onConfirmed={() => {
                setFillConfirm(null);
                fillConfirmDone(true);
                setSavedNote(`Done — your login is being filled in on ${fillConfirm}.`);
              }}
              onCancel={() => {
                setFillConfirm(null);
                fillConfirmDone(false);
              }}
            />
          </div>
        )}
        {savedNote && (
          <div className="storage-notice" role="status">
            <span>{savedNote}</span>
            <button type="button" className="ghost" onClick={() => setSavedNote(null)}>
              OK
            </button>
          </div>
        )}

        {hasList && pane.kind !== "empty" && (
          <button type="button" className="ghost back-to-list" onClick={() => setPane({ kind: "empty" })}>
            <Icon name="arrow-left" /> Back to {section}
          </button>
        )}

        {section === "passwords" && pane.kind === "empty" && <StaySafeBar onOpen={(place) => go(place)} />}
        {section === "passwords" && pane.kind === "empty" && (
          <div className="center">
            <Empty
              icon="key"
              title={counts.passwords === 0 ? "Your first password" : "Pick a password"}
              text={
                counts.passwords === 0
                  ? "Save a website or app login here. It's locked on this device before it goes anywhere."
                  : "Pick one from the list on the left, or add a new one."
              }
              action={
                <div className="stack" style={{ alignItems: "center" }}>
                  <button type="button" className="primary big" onClick={() => setPane({ kind: "new" })}>
                    <Icon name="plus" /> Add a password
                  </button>
                  {counts.passwords === 0 && (
                    <button type="button" className="link" onClick={() => setPane({ kind: "import" })}>
                      Have passwords saved in Chrome or another app? Bring them all in →
                    </button>
                  )}
                </div>
              }
            />
          </div>
        )}
        {section === "documents" && pane.kind === "empty" && (
          <div className="center">
            <Empty
              icon="file"
              title={counts.documents === 0 ? "Keep a document safe" : "Pick a document"}
              text="ID cards, passports, certificates, contracts — photos or files. Each one is locked, even its name."
              action={
                <button type="button" className="primary big" onClick={() => fileInput.current?.click()}>
                  <Icon name="plus" /> Add a document
                </button>
              }
            />
          </div>
        )}

        {section === "team" && (
          <Page>
            <OrgPanel
              joinToken={joinToken}
              onJoined={() => {
                setJoinToken(null);
                history.replaceState(null, "", location.pathname + location.search);
              }}
            />
          </Page>
        )}
        {section === "help" && (
          <Page>
            <HelpPanel onGo={(where) => go(where)} />
          </Page>
        )}
        {section === "safety" && (
          <Page>
            <SafetyPanel onOpen={(place) => go(place)} attention={pendingApprovals} />
          </Page>
        )}
        {SAFETY.has(section) && section !== "safety" && (
          <div className="safety-crumb">
            <button type="button" className="ghost" onClick={() => go("safety")}>
              <Icon name="arrow-left" /> Safety
            </button>
            <span aria-hidden>/</span>
            <strong>{SAFETY_TITLES[section as SafetyPlace]}</strong>
          </div>
        )}
        {section === "confirm" && (
          <Page>
            <ConfirmMethodsPanel />
          </Page>
        )}
        {section === "keys" && (
          <Page>
            <SecuritySettings onClose={() => go("safety")} />
          </Page>
        )}
        {section === "backup" && (
          <Page>
            <div className="stack">
              <BackupPanel
                onClose={() => go("safety")}
                // A restore wipes and replaces local storage, so everything this
                // page is holding is now about something that no longer exists.
                // Reloading is the honest way to start again from what is there.
                onRestored={() => window.location.reload()}
              />
              <ExportPanel />
            </div>
          </Page>
        )}
        {section === "health" && (
          <Page>
            <HealthPanel
              onOpen={(id) => {
                go("passwords");
                setPane({ kind: "view", id });
              }}
            />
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
            <div className="stack" style={{ width: "100%", alignItems: "center" }}>
              <SyncPanel onClose={() => go("safety")} onSignedInChange={setSignedIn} />
              {signedIn && <TwoStepCard />}
            </div>
          </Page>
        )}
        {section === "settings" && (
          <Page>
            <LockSettings onClose={() => go("safety")} />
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
            key={pane.id + (pane.copy ? ":copy" : "")}
            id={pane.id}
            copyOnOpen={pane.copy === true}
            onEdit={() => setPane({ kind: "edit", id: pane.id })}
            onDelete={() => remove(pane.id)}
            onChanged={() => reload(query)}
          />
        )}
        {pane.kind === "edit" && section === "passwords" && (
          <EditLoader id={pane.id} onCancel={() => setPane({ kind: "view", id: pane.id })} onSave={save} />
        )}
        {pane.kind === "import" && section === "passwords" && (
          <Page>
            <ImportPanel
              onDone={async () => {
                await reload(query);
                setPane({ kind: "empty" });
              }}
            />
          </Page>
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
  const [needPresence, setNeedPresence] = useState(false);
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    let live = true;
    Promise.all([call("view", { id }), call("reveal", { id })])
      .then(([view, password]) => {
        if (live) setInitial({ view, password });
      })
      .catch((e: unknown) => {
        const msg = e instanceof Error ? e.message : String(e);
        if (!live) return;
        // Editing shows the password, so the screen-lock check applies: ask for
        // the passphrase, then try again — never a raw error code.
        if (msg === PRESENCE_REQUIRED) setNeedPresence(true);
        // A guarded item's password needs a guardian to open, so editing one
        // cannot quietly fetch it. Say so rather than showing an endless spinner.
        else setError(msg);
      });
    return () => {
      live = false;
    };
  }, [id, attempt]);
  if (needPresence)
    return (
      <div className="center">
        <div className="card narrow">
          <PresencePrompt
            reason="Editing shows this password. Enter your main password to continue — this stops someone using your computer while you are away from it."
            onConfirmed={() => {
              setNeedPresence(false);
              setAttempt((n) => n + 1);
            }}
            onCancel={onCancel}
          />
        </div>
      </div>
    );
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
