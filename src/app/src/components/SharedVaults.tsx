import { type FormEvent, useCallback, useEffect, useState } from "react";
import { copySecret } from "../vault/clipboard";
import { call, onEvent } from "../vault/client";
import { friendly } from "../vault/friendly";
import { PRESENCE_REQUIRED, type RecordInput, type SharedInfo, type SharedPerson, type Summary } from "../vault/protocol";
import { loadClipboardTtlMs } from "../vault/settings";
import { Generator } from "./Generator";
import { PresencePrompt } from "./PresencePrompt";

// Shared vaults for one organisation (docs/ORGANIZATIONS_PLAN.md, layer 2).
// Everything here goes through the vault worker: keys and decrypted items stay
// in the core, and a password leaves it only on Show or Copy.

const message = (e: unknown) => friendly(e instanceof Error ? e.message : String(e));

export function SharedVaults({ orgId, isAdmin }: { orgId: string; isAdmin: boolean }) {
  const [list, setList] = useState<SharedInfo[] | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const all = await call("sharedRefresh", undefined);
      setList(all.filter((s) => s.orgId === orgId));
      setError(null);
    } catch (e) {
      setError(message(e));
      setList((l) => l ?? []);
    }
  }, [orgId]);

  useEffect(() => {
    void load();
  }, [load]);
  // A teammate's change arrives with the background sync.
  useEffect(() => onEvent((e) => e.event === "changed" && void load()), [load]);

  const current = list?.find((s) => s.id === open) ?? null;
  if (current) return <SharedVaultView info={current} onBack={() => setOpen(null)} onChanged={load} />;

  return (
    <div className="card stack">
      <h3>Shared vaults</h3>
      <p className="muted">
        Folders of passwords your team opens together. Locked so only the people you add can read them — not SNS Vault,
        and not admins you did not add.
      </p>
      {error && <p className="error">{error}</p>}
      {list === null ? (
        <p className="muted">Loading…</p>
      ) : list.length === 0 ? (
        <p className="muted">{isAdmin ? "None yet. Create the first one below." : "Nobody has shared a vault with you yet."}</p>
      ) : (
        <ul className="org-people">
          {list.map((s) => (
            <li key={s.id}>
              <span className="who">
                <strong>{s.name}</strong>
                <small>
                  {s.count} password{s.count === 1 ? "" : "s"}
                  {s.canManage ? " · you manage it" : ""}
                  {s.rotationDue ? " · key change needed" : ""}
                </small>
              </span>
              <button type="button" className="primary" onClick={() => setOpen(s.id)}>
                Open
              </button>
            </li>
          ))}
        </ul>
      )}
      {isAdmin && <CreateShared orgId={orgId} onCreated={async (id) => { await load(); setOpen(id); }} />}
      <MyFingerprint />
    </div>
  );
}

function CreateShared({ orgId, onCreated }: { orgId: string; onCreated: (id: string) => void }) {
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const { id } = await call("sharedCreate", { orgId, name: name.trim() });
      setName("");
      onCreated(id);
    } catch (err) {
      setError(message(err));
    } finally {
      setBusy(false);
    }
  }
  return (
    <form className="row wrap" onSubmit={submit}>
      <input aria-label="New shared vault name" placeholder="e.g. Accounts, Court portals" value={name} onChange={(e) => setName(e.target.value)} maxLength={100} required />
      <button type="submit" disabled={busy || name.trim().length < 1}>
        {busy ? "Creating…" : "Create shared vault"}
      </button>
      {error && <p className="error">{error}</p>}
    </form>
  );
}

function MyFingerprint() {
  const [fp, setFp] = useState<string | null>(null);
  useEffect(() => {
    call("sharingFingerprint", undefined).then(setFp, () => setFp(null));
  }, []);
  if (!fp) return null;
  return (
    <p className="muted small">
      Your sharing key: <code>{fp}</code> — when someone adds you, they can check they see the same.
    </p>
  );
}

const EMPTY: RecordInput = { title: "", username: "", password: "", url: "", notes: "", tags: [] };

function SharedVaultView({ info, onBack, onChanged }: { info: SharedInfo; onBack: () => void; onChanged: () => Promise<void> }) {
  const [query, setQuery] = useState("");
  const [items, setItems] = useState<Summary[]>([]);
  const [editing, setEditing] = useState<{ id?: string; input: RecordInput } | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadItems = useCallback(async () => {
    try {
      setItems(await call("sharedItems", { sharedId: info.id, query }));
    } catch (e) {
      setError(message(e));
    }
  }, [info.id, query]);

  useEffect(() => {
    void loadItems();
  }, [loadItems]);
  useEffect(() => onEvent((e) => e.event === "changed" && void loadItems()), [loadItems]);

  async function startEdit(id?: string) {
    setError(null);
    if (!id) return setEditing({ input: { ...EMPTY } });
    try {
      const v = await call("sharedView", { sharedId: info.id, id });
      setEditing({ id, input: { title: v.title, username: v.username, password: "", url: v.url, notes: v.notes, tags: [...v.tags] } });
    } catch (e) {
      setError(message(e));
    }
  }

  return (
    <div className="stack">
      <div className="row wrap">
        <button type="button" className="ghost" onClick={onBack}>
          ← Shared vaults
        </button>
        <h3>{info.name}</h3>
        <span className="badge">{info.orgName}</span>
      </div>
      {error && <p className="error">{error}</p>}

      <div className="card stack">
        <div className="row wrap">
          <input type="search" aria-label="Search this shared vault" placeholder="Search" value={query} onChange={(e) => setQuery(e.target.value)} />
          <button type="button" className="primary" onClick={() => void startEdit()}>
            + Add a password
          </button>
        </div>
        {editing && (
          <SharedEditor
            sharedId={info.id}
            editing={editing}
            onDone={async () => {
              setEditing(null);
              await loadItems();
              await onChanged();
            }}
            onCancel={() => setEditing(null)}
          />
        )}
        {items.length === 0 ? (
          <p className="muted">No passwords here yet.</p>
        ) : (
          <ul className="org-people">
            {items.map((it) => (
              <SharedRow key={it.id} sharedId={info.id} item={it} onEdit={() => void startEdit(it.id)} onRemoved={loadItems} />
            ))}
          </ul>
        )}
      </div>

      <SharedMembers info={info} onChanged={onChanged} onGone={onBack} />
    </div>
  );
}

function SharedRow({ sharedId, item, onEdit, onRemoved }: { sharedId: string; item: Summary; onEdit: () => void; onRemoved: () => Promise<void> }) {
  const [shown, setShown] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const [confirm, setConfirm] = useState<(() => void) | null>(null);
  const [sure, setSure] = useState(false);

  async function withPassword(use: (pw: string) => Promise<void> | void) {
    try {
      use(await call("sharedReveal", { sharedId, id: item.id }));
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      if (msg === PRESENCE_REQUIRED) setConfirm(() => () => void withPassword(use));
      else setNote(message(e));
    }
  }

  return (
    <li>
      <span className="who">
        <strong>{item.title || "(no name)"}</strong>
        <small>{item.username || item.url || " "}</small>
        {shown !== null && <code className="shown">{shown}</code>}
        {note && <small className="muted">{note}</small>}
      </span>
      <span className="row tight">
        <button type="button" onClick={() => (shown !== null ? setShown(null) : void withPassword((pw) => setShown(pw)))}>
          {shown !== null ? "Hide" : "Show"}
        </button>
        <button
          type="button"
          onClick={() =>
            void withPassword(async (pw) => {
              try {
                await copySecret(pw, loadClipboardTtlMs());
                setNote("Copied — cleared from the clipboard shortly.");
              } catch {
                setNote("Couldn't copy.");
              }
            })
          }
        >
          Copy
        </button>
        <button type="button" onClick={onEdit}>
          Edit
        </button>
        {sure ? (
          <>
            <button
              type="button"
              className="danger"
              onClick={async () => {
                try {
                  await call("sharedRemove", { sharedId, id: item.id });
                  await onRemoved();
                } catch (e) {
                  setNote(message(e));
                }
              }}
            >
              Yes, delete for everyone
            </button>
            <button type="button" onClick={() => setSure(false)}>
              Cancel
            </button>
          </>
        ) : (
          <button type="button" className="danger-ghost" onClick={() => setSure(true)}>
            Delete
          </button>
        )}
      </span>
      {confirm && (
        <div className="card narrow">
          <PresencePrompt
            reason="Confirm it's you to see this shared password."
            onConfirmed={() => {
              const next = confirm;
              setConfirm(null);
              next();
            }}
            onCancel={() => setConfirm(null)}
          />
        </div>
      )}
    </li>
  );
}

function SharedEditor({
  sharedId,
  editing,
  onDone,
  onCancel,
}: {
  sharedId: string;
  editing: { id?: string; input: RecordInput };
  onDone: () => Promise<void>;
  onCancel: () => void;
}) {
  const [f, setF] = useState<RecordInput>(editing.input);
  const [gen, setGen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const set = (k: keyof RecordInput) => (e: { target: { value: string } }) => setF((x) => ({ ...x, [k]: e.target.value }));

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      let input = f;
      // Editing without typing a new password keeps the one already saved.
      if (editing.id && !f.password) input = { ...f, password: await call("sharedReveal", { sharedId, id: editing.id }) };
      await call("sharedSave", { sharedId, id: editing.id, input });
      await onDone();
    } catch (err) {
      setError(message(err));
      setBusy(false);
    }
  }

  return (
    <form className="stack shared-editor" onSubmit={submit}>
      <label>
        Name
        <input value={f.title} onChange={set("title")} placeholder="e.g. Income tax portal" required maxLength={200} />
      </label>
      <label>
        Username or email
        <input value={f.username} onChange={set("username")} autoComplete="off" maxLength={200} />
      </label>
      <label>
        Password{editing.id ? " (leave empty to keep it)" : ""}
        <span className="row tight">
          <input aria-label="Password" type="text" className="mono" value={f.password} onChange={set("password")} autoComplete="off" spellCheck={false} maxLength={4096} />
          <button type="button" onClick={() => setGen((g) => !g)}>
            Generate
          </button>
        </span>
      </label>
      {gen && (
        <Generator
          onUse={(pw) => {
            setF((x) => ({ ...x, password: pw }));
            setGen(false);
          }}
        />
      )}
      <label>
        Website
        <input value={f.url} onChange={set("url")} placeholder="https://" maxLength={2048} />
      </label>
      <label>
        Notes
        <textarea value={f.notes} onChange={set("notes")} rows={2} maxLength={10000} />
      </label>
      {error && <p className="error">{error}</p>}
      <div className="row">
        <button type="submit" className="primary" disabled={busy}>
          {busy ? "Saving…" : "Save for everyone in this vault"}
        </button>
        <button type="button" onClick={onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}

function SharedMembers({ info, onChanged, onGone }: { info: SharedInfo; onChanged: () => Promise<void>; onGone: () => void }) {
  const [data, setData] = useState<{
    members: Array<{ userId: string; email: string | null; canManage: boolean; you: boolean }>;
    others: SharedPerson[];
    rotationDue: boolean;
  } | null>(null);
  const [pick, setPick] = useState("");
  const [manage, setManage] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setData(await call("sharedPeople", { sharedId: info.id }));
    } catch (e) {
      setError(message(e));
    }
  }, [info.id]);
  useEffect(() => {
    void load();
  }, [load]);

  async function act(fn: () => Promise<unknown>, after?: () => void) {
    setBusy(true);
    setError(null);
    try {
      await fn();
      if (after) return after();
      await load();
      await onChanged();
    } catch (e) {
      setError(message(e));
    } finally {
      setBusy(false);
    }
  }

  const chosen = data?.others.find((o) => o.userId === pick);
  return (
    <div className="card stack">
      <h3>Who can open it</h3>
      {data?.rotationDue && (
        <div className="invite-link">
          <p>Someone lost access since the key was last changed. Change it so nothing saved from now on opens with the key they held.</p>
          {info.canManage && (
            <button type="button" className="primary" disabled={busy} onClick={() => void act(() => call("sharedRotate", { sharedId: info.id }))}>
              {busy ? "Changing…" : "Change the key now"}
            </button>
          )}
        </div>
      )}
      {!data ? (
        <p className="muted">Loading…</p>
      ) : (
        <ul className="org-people">
          {data.members.map((m) => (
            <li key={m.userId}>
              <span className="who">
                <strong>{m.email ?? "(unknown)"}</strong>
                <small>
                  {m.canManage ? "manages" : "can use"}
                  {m.you ? " · you" : ""}
                </small>
              </span>
              {(info.canManage || m.you) && (
                <button
                  type="button"
                  className="danger-ghost"
                  disabled={busy}
                  onClick={() =>
                    void act(
                      () => call("sharedRevoke", { sharedId: info.id, userId: m.userId }),
                      m.you
                        ? () => {
                            void onChanged();
                            onGone();
                          }
                        : undefined,
                    )
                  }
                >
                  {m.you ? "Leave" : "Remove"}
                </button>
              )}
            </li>
          ))}
        </ul>
      )}
      {info.canManage && data && data.others.length > 0 && (
        <div className="stack">
          <div className="row wrap">
            <select aria-label="Person to add" value={pick} onChange={(e) => setPick(e.target.value)}>
              <option value="">Add someone from {info.orgName}…</option>
              {data.others.map((o) => (
                <option key={o.userId} value={o.userId} disabled={!o.fingerprint}>
                  {o.email}
                  {o.fingerprint ? "" : " (hasn't opened SNS Vault yet)"}
                </option>
              ))}
            </select>
            <label className="row tight">
              <input type="checkbox" checked={manage} onChange={(e) => setManage(e.target.checked)} /> can manage
            </label>
            <button
              type="button"
              className="primary"
              disabled={!chosen?.fingerprint || busy}
              onClick={() =>
                void act(async () => {
                  await call("sharedGrant", { sharedId: info.id, userId: pick, canManage: manage });
                  setPick("");
                  setManage(false);
                })
              }
            >
              Add
            </button>
          </div>
          {chosen?.fingerprint && (
            <p className="muted small">
              Their sharing key: <code>{chosen.fingerprint}</code>. To be certain, ask them to read theirs out — it is shown at
              the bottom of their Team page.
            </p>
          )}
        </div>
      )}
      {info.canManage && (
        <DeleteShared sharedId={info.id} onDeleted={async () => { await onChanged(); onGone(); }} />
      )}
      {error && <p className="error">{error}</p>}
    </div>
  );
}

function DeleteShared({ sharedId, onDeleted }: { sharedId: string; onDeleted: () => Promise<void> }) {
  const [sure, setSure] = useState(false);
  const [error, setError] = useState<string | null>(null);
  return sure ? (
    <div className="row wrap">
      <span>Delete this shared vault and every password in it, for everyone?</span>
      <button
        type="button"
        className="danger"
        onClick={async () => {
          try {
            await call("sharedDelete", { sharedId });
            await onDeleted();
          } catch (e) {
            setError(message(e));
          }
        }}
      >
        Yes, delete
      </button>
      <button type="button" onClick={() => setSure(false)}>
        Cancel
      </button>
      {error && <p className="error">{error}</p>}
    </div>
  ) : (
    <button type="button" className="danger-ghost" onClick={() => setSure(true)}>
      Delete shared vault
    </button>
  );
}
