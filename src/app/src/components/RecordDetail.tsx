import { type ReactNode, useCallback, useEffect, useRef, useState } from "react";
import { call, onEvent } from "../vault/client";
import { friendly } from "../vault/friendly";
import { copySecret, type ClearOutcome } from "../vault/clipboard";
import { loadClipboardTtlMs } from "../vault/settings";
import { PRESENCE_REQUIRED, type RecordView, type RevealStatus } from "../vault/protocol";
import { Icon } from "./Icon";
import { PresencePrompt } from "./PresencePrompt";

// One password record.
//
// A guarded item looks the same as any other until you try to open it — then
// its password comes from a guardian, not from this device. The screen says
// which, and while it waits it shows the two digits the person must type on the
// guardian, so the approval cannot be a blind tap.

type Pending = { action: () => Promise<void> } | null;

export function RecordDetail({
  id,
  onEdit,
  onDelete,
  onChanged,
  copyOnOpen = false,
}: {
  id: string;
  onEdit: () => void;
  onDelete: () => void;
  onChanged?: () => void;
  /** Opened from the list's copy button: copy the password as soon as it can be. */
  copyOnOpen?: boolean;
}) {
  const [rec, setRec] = useState<RecordView | null>(null);
  const [password, setPassword] = useState<string | null>(null);
  const [guardedNotes, setGuardedNotes] = useState<string | null>(null);
  const [copied, setCopied] = useState<string | null>(null);
  const [clipboardNote, setClipboardNote] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [presence, setPresence] = useState<Pending>(null);
  const [waiting, setWaiting] = useState<RevealStatus | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [guardPanel, setGuardPanel] = useState(false);
  const [guardians, setGuardians] = useState(0);
  const [now, setNow] = useState(Date.now());

  const [loadError, setLoadError] = useState<string | null>(null);
  const load = useCallback(async () => {
    try {
      setLoadError(null);
      setRec(await call("view", { id }));
    } catch (e) {
      // Gone (deleted on another device and synced away) or unreadable: say so
      // instead of "Loading…" for ever.
      setLoadError(friendly(e instanceof Error ? e.message : String(e)));
    }
  }, [id]);

  // "Copy" from the list: copy once the item is loaded — through the same
  // checks as the Copy button here, including "confirm it's you".
  const copiedOnOpen = useRef(false);
  useEffect(() => {
    if (!copyOnOpen || !rec || rec.guarded || copiedOnOpen.current) return;
    copiedOnOpen.current = true;
    void copyPassword();
  }, [copyOnOpen, rec]);

  useEffect(() => {
    void load();
    void call("guardianSummary", undefined)
      .then((s) => setGuardians(s.guardians))
      .catch(() => setGuardians(0));
  }, [load]);

  // Progress of a guarded reveal, pushed by the worker.
  useEffect(
    () =>
      onEvent((e) => {
        if (e.event === "revealStatus") setWaiting(e.status);
      }),
    [],
  );

  // The countdown on the waiting card.
  useEffect(() => {
    if (!waiting || waiting.kind !== "sent") return;
    // Start from the real time, not whenever the clock last ticked: otherwise
    // the first frame can show more than the sixty seconds a request lives.
    setNow(Date.now());
    const t = setInterval(() => setNow(Date.now()), 500);
    return () => clearInterval(t);
  }, [waiting]);

  /**
   * Run an action that may need the presence gate. If the worker says a
   * confirmation is needed, ask for it and then run the action once more.
   */
  async function gated(action: () => Promise<void>) {
    setError(null);
    try {
      await action();
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      if (msg === PRESENCE_REQUIRED) setPresence({ action });
      else setError(friendly(msg));
    }
  }

  async function toggleReveal() {
    if (password !== null) {
      // Dropped from page state as soon as it is hidden.
      setPassword(null);
      setGuardedNotes(null);
      return;
    }
    if (rec?.guarded) return openGuarded();
    await gated(async () => setPassword(await call("reveal", { id })));
  }

  async function openGuarded() {
    setBusy(true);
    setError(null);
    try {
      const out = await call("guardedReveal", { id, mode: "open" });
      setPassword(out.password);
      setGuardedNotes(out.notes);
      await load(); // the ratchet bumped the revision
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
      setWaiting(null);
    }
  }

  const OUTCOME_NOTE: Record<ClearOutcome, string | null> = {
    cleared: null,
    superseded: null,
    cancelled: null,
    unavailable:
      "Could not auto-clear the clipboard — this browser did not grant clipboard read access. Use Clear clipboard, or paste something else.",
  };

  /** Secrets go through the timed-clear path; non-secret fields do not. */
  async function copy(label: string, value: string, secret: boolean) {
    const ttl = loadClipboardTtlMs();
    setClipboardNote(null);
    let handle;
    try {
      handle = await copySecret(value, secret ? ttl : 1_000);
    } catch {
      setError("Couldn't copy — this browser refused the clipboard. Select the text and copy it by hand.");
      return;
    }
    setCopied(label);
    setTimeout(() => setCopied((c) => (c === label ? null : c)), 1500);
    if (secret) {
      void handle.done.then((outcome) => setClipboardNote(OUTCOME_NOTE[outcome]));
    }
  }

  async function copyPassword() {
    if (rec?.guarded) {
      // A guarded password is copied only once it has been opened on screen,
      // through a guardian. Copy never becomes a second, quieter way in.
      if (password === null) return openGuarded();
      return copy("password", password, true);
    }
    await gated(async () => copy("password", await call("reveal", { id }), true));
  }

  async function guard(dual: boolean, allowSingle: boolean) {
    setBusy(true);
    setError(null);
    try {
      await call("guardItem", { id, dual, allowSingle });
      setGuardPanel(false);
      setPassword(null);
      await load();
      onChanged?.();
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      setError(
        msg === "SINGLE_GUARDIAN"
          ? "You have only one guardian. If you lose it, this item can be opened only with your backup words. Add a second guardian, or choose “Guard with one guardian” to accept that."
          : msg,
      );
    } finally {
      setBusy(false);
    }
  }

  async function unguard() {
    setBusy(true);
    setError(null);
    try {
      await call("guardedReveal", { id, mode: "unguard" });
      setPassword(null);
      setGuardedNotes(null);
      await load();
      onChanged?.();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
      setWaiting(null);
    }
  }

  if (!rec)
    return loadError ? (
      <div className="center">
        <p className="error">{loadError}</p>
      </div>
    ) : (
      <div className="center muted">Loading…</div>
    );

  const secondsLeft = waiting?.kind === "sent" ? Math.min(60, Math.max(0, Math.ceil((waiting.expiresAt - now) / 1000))) : 0;

  return (
    <article className="record">
      <header className="record-head">
        <span className="avatar big" aria-hidden>
          {(rec.title.trim()[0] ?? "?").toUpperCase()}
        </span>
        <div>
          <h1>{rec.title || "(untitled)"}</h1>
          <div className="muted small">
            Updated {new Date(rec.updatedAt).toLocaleString()} · revision {rec.revision}
          </div>
        </div>
        {rec.guarded && (
          <span
            className="badge brass"
            title={rec.dual ? "Opening this item needs both guardians to approve" : "Opening this item needs a guardian's approval"}
          >
            <span className="seal">
              <Icon name="seal" />
            </span>
            {rec.dual ? "Guarded · dual control" : "Guarded"}
          </span>
        )}
      </header>

      {presence && (
        <PresencePrompt
          onCancel={() => setPresence(null)}
          onConfirmed={() => {
            const next = presence.action;
            setPresence(null);
            void gated(next);
          }}
        />
      )}

      {busy && waiting?.kind === "sent" && (
        <div className="request waiting-card" role="status">
          <div className="request-head">{rec.dual ? "Waiting for both guardians" : "Waiting for your guardian"}</div>
          <div className="request-body">
            <p>
              A request has gone to <strong>{waiting.guardians.join(" and ")}</strong>.{" "}
              {rec.dual ? "On each of them" : waiting.guardians.length > 1 ? "On either one" : "On that device"}, check it
              names <strong>{rec.title || "this item"}</strong>, then type these two digits to approve:
            </p>
            <div className="match-digits" aria-label={`Digits ${waiting.digits.split("").join(" ")}`}>
              {waiting.digits}
            </div>
            <p className="small muted">Expires in {secondsLeft}s. Nothing is opened until {rec.dual ? "both guardians approve" : "a guardian approves"}.</p>
          </div>
        </div>
      )}
      {waiting?.kind === "denied" && (
        <p className="error">Denied on {waiting.by}. If you did not deny this yourself, treat it as a warning sign.</p>
      )}

      <dl className="fields">
        {rec.username && (
          <Field label="Username">
            <span className="mono">{rec.username}</span>
            <button type="button" onClick={() => copy("username", rec.username, false)}>
              {copied === "username" ? "Copied" : "Copy"}
            </button>
          </Field>
        )}

        {rec.hasPassword && (
          <Field label="Password">
            <span className="mono">{password ?? "••••••••••••"}</span>
            <button type="button" onClick={toggleReveal} disabled={busy}>
              {password !== null ? "Hide" : rec.guarded ? (busy ? "Asking…" : rec.dual ? "Ask both guardians" : "Ask guardian") : "Show"}
            </button>
            <button type="button" onClick={copyPassword} disabled={busy}>
              {copied === "password" ? "Copied" : "Copy"}
            </button>
          </Field>
        )}

        {rec.url && (
          <Field label="Website">
            <span className="mono">{rec.url}</span>
            <button type="button" onClick={() => copy("url", rec.url, false)}>
              {copied === "url" ? "Copied" : "Copy"}
            </button>
          </Field>
        )}

        {rec.tags.length > 0 && (
          <Field label="Tags">
            <span className="tags">
              {rec.tags.map((t) => (
                <span key={t} className="tag">
                  {t}
                </span>
              ))}
            </span>
          </Field>
        )}

        {(guardedNotes ?? rec.notes) && (
          <Field label="Notes">
            <pre className="notes">{guardedNotes ?? rec.notes}</pre>
          </Field>
        )}
        {rec.guarded && guardedNotes === null && (
          <Field label="Notes">
            <span className="muted small">Guarded — opened together with the password.</span>
          </Field>
        )}
      </dl>

      {error && <p className="error">{error}</p>}
      {clipboardNote && <p className="hint warn">{clipboardNote}</p>}

      {guardPanel && !rec.guarded && (
        <div className="card guard-card">
          <span className="eyebrow">Guard this item</span>
          <h3>Require a guardian to open it</h3>
          <p className="small muted">
            Its password and notes move into a lock that needs one of your guardians to approve every opening. Software
            on this computer — even with your vault unlocked — cannot open it without a person approving on the
            guardian. Its name, username and website stay visible so you can still find it.
          </p>
          <div className="row wrap">
            <button type="button" className="primary" disabled={busy || guardians === 0} onClick={() => guard(false, false)}>
              {guardians >= 2 ? "Guard — any one guardian approves" : "Guard it"}
            </button>
            {guardians === 1 && (
              <button type="button" disabled={busy} onClick={() => guard(false, true)}>
                Guard with one guardian
              </button>
            )}
            {guardians >= 2 && (
              <button type="button" disabled={busy} onClick={() => guard(true, false)}>
                Dual control — both must approve
              </button>
            )}
            <button type="button" className="ghost" onClick={() => setGuardPanel(false)}>
              Cancel
            </button>
          </div>
          {guardians === 0 && (
            <p className="hint warn">You have no guardians yet. Add one from Guardians in the sidebar first.</p>
          )}
        </div>
      )}

      <footer className="row wrap">
        <button type="button" className="primary" onClick={onEdit}>
          Edit
        </button>
        {!rec.guarded ? (
          <button type="button" onClick={() => setGuardPanel((v) => !v)}>
            <span className="seal">
              <Icon name="seal" />
            </span>{" "}
            Guard…
          </button>
        ) : (
          <button type="button" onClick={unguard} disabled={busy} title="Needs a guardian's approval, like opening it">
            Remove guard
          </button>
        )}
        <span className="spacer" />
        {!confirmDelete ? (
          <button type="button" className="danger-ghost" onClick={() => setConfirmDelete(true)}>
            Delete
          </button>
        ) : (
          <>
            <span className="muted">Delete permanently?</span>
            <button type="button" className="danger" onClick={onDelete}>
              Yes, delete
            </button>
            <button type="button" onClick={() => setConfirmDelete(false)}>
              Cancel
            </button>
          </>
        )}
      </footer>
    </article>
  );
}

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="field">
      <dt>{label}</dt>
      <dd>
        <div className="row tight wrap">{children}</div>
      </dd>
    </div>
  );
}
