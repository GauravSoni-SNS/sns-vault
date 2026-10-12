import { type ReactNode, useEffect, useState } from "react";
import { call } from "../vault/client";
import { loadChecklistHidden, loadLastBackupAt, saveChecklistHidden } from "../vault/settings";
import { Icon, type IconName } from "./Icon";

// The first thing an unlocked vault shows.
//
// It answers three questions for someone who has never used a password manager:
// what is this for (one sentence), what can I do now (two big buttons), and what
// should I set up so I never lose it (three steps, each with one button). The
// extras — face/phone codes, more devices, second-device approval — live on the
// Safety page, so this page never asks for more than three things.

export type HomeTarget =
  | "safety"
  | "confirm"
  | "keys"
  | "sync"
  | "backup"
  | "devices"
  | "guardians"
  | "help"
  | "passwords"
  | "documents";

interface Facts {
  hasRecoveryKey: boolean;
  signedIn: boolean;
  lastSyncAt: number | null;
}

const DAY = 24 * 60 * 60 * 1000;
/** A backup older than this no longer counts as having one. */
const BACKUP_STALE_DAYS = 30;

export function HomePanel({
  counts,
  onGo,
  onNewPassword,
  onNewDocument,
}: {
  counts: { passwords: number; documents: number };
  onGo: (where: HomeTarget) => void;
  onNewPassword: () => void;
  onNewDocument: () => void;
}) {
  // Filled in as each answer arrives: the backup-words check is instant, the
  // account check needs the network, and one slow answer must not hold the
  // whole page back.
  const [known, setKnown] = useState<Partial<Facts>>({});
  const [hidden, setHidden] = useState(loadChecklistHidden());
  const lastBackupAt = loadLastBackupAt();

  useEffect(() => {
    let live = true;
    const learn = (f: Partial<Facts>) => {
      if (live) setKnown((k) => ({ ...k, ...f }));
    };
    call("recoveryState", undefined).then(
      (r) => learn({ hasRecoveryKey: r.hasKey }),
      () => learn({ hasRecoveryKey: false }),
    );
    call("syncState", undefined).then(
      (r) => learn({ signedIn: r.authenticated, lastSyncAt: r.lastSyncAt }),
      () => learn({ signedIn: false, lastSyncAt: null }),
    );
    return () => {
      live = false;
    };
  }, []);

  const backupFresh = lastBackupAt !== null && Date.now() - lastBackupAt < BACKUP_STALE_DAYS * DAY;
  const facts = known;

  const steps: Step[] =
    facts.hasRecoveryKey !== undefined
      ? [
          {
            done: facts.hasRecoveryKey,
            icon: "lifebuoy",
            title: "Write down your 24 backup words",
            why: "If you ever forget your main password, these words are the only way back in. Nobody — not even us — can reset it.",
            action: facts.hasRecoveryKey ? null : { label: "Get my backup words", go: () => onGo("keys") },
          },
          {
            done: facts.signedIn === true,
            pending: facts.signedIn === undefined,
            icon: "sync",
            title: "Turn on the online copy",
            why: "Keeps a locked copy online, so nothing is lost if this device breaks — and lets you open your vault on your phone too. We can't read it.",
            action: facts.signedIn !== false ? null : { label: "Turn it on", go: () => onGo("sync") },
          },
          {
            done: backupFresh,
            icon: "archive",
            title: lastBackupAt && !backupFresh ? "Save a new backup file" : "Save a backup file",
            why:
              lastBackupAt && !backupFresh
                ? `Your last backup file is ${Math.floor((Date.now() - lastBackupAt) / DAY)} days old. Save a new one so it includes your latest changes.`
                : "One locked file with everything in it, that you keep yourself. If you delete something by mistake, this file still has it.",
            action: backupFresh ? null : { label: "Save backup file", go: () => onGo("backup") },
          },
        ]
      : [];

  const done = steps.filter((s) => s.done).length;
  const allDone = steps.length > 0 && done === steps.length;

  return (
    <div className="home stack">
      <div className="page-head">
        <span className="eyebrow">Home</span>
        <h1>Your private vault</h1>
        <p>Keep your passwords and important documents here. Everything is locked so only you can open it.</p>
      </div>

      <section className="home-actions" aria-label="Add something">
        <button type="button" className="home-action" onClick={onNewPassword}>
          <span className="home-action-icon" aria-hidden>
            <Icon name="key" />
          </span>
          <span>
            <strong>Add a password</strong>
            <small>A website or app login — email, bank, social media…</small>
          </span>
        </button>
        <button type="button" className="home-action" onClick={onNewDocument}>
          <span className="home-action-icon" aria-hidden>
            <Icon name="file" />
          </span>
          <span>
            <strong>Add a document</strong>
            <small>A photo or file — ID card, passport, certificate, contract…</small>
          </span>
        </button>
      </section>

      {steps.length > 0 && !(hidden && allDone) && (
        <section className="card checklist">
          <div className="title-row">
            <div>
              <span className="eyebrow">Stay safe</span>
              <h2 style={{ margin: 0 }}>
                {allDone ? "You're all set — well done" : `3 steps so you never lose anything · ${done} of 3 done`}
              </h2>
            </div>
            {allDone && (
              <button
                type="button"
                className="ghost"
                onClick={() => {
                  saveChecklistHidden(true);
                  setHidden(true);
                }}
              >
                Hide this
              </button>
            )}
          </div>
          <div className="progress" role="progressbar" aria-valuemin={0} aria-valuemax={steps.length} aria-valuenow={done}>
            <i style={{ width: `${(done / Math.max(1, steps.length)) * 100}%` }} />
          </div>
          <ol className="steps-list">
            {steps.map((s) => (
              <StepRow key={s.title} step={s} />
            ))}
          </ol>
          <button type="button" className="link" onClick={() => onGo("safety")}>
            Want more protection, like face unlock or a phone code? Open Safety →
          </button>
        </section>
      )}

      <section className="tiles">
        <Tile icon="key" label="Passwords" value={String(counts.passwords)} onClick={() => onGo("passwords")} />
        <Tile icon="file" label="Documents" value={String(counts.documents)} onClick={() => onGo("documents")} />
        <Tile
          icon="sync"
          label="Online copy"
          value={
            facts.signedIn === undefined
              ? "…"
              : !facts.signedIn
                ? "Off"
                : facts.lastSyncAt
                  ? `Saved ${timeAgo(facts.lastSyncAt)}`
                  : "Starting…"
          }
          onClick={() => onGo("sync")}
        />
      </section>

      <section className="card">
        <span className="eyebrow">Good to know</span>
        <ul className="plain-list">
          <li>
            <Icon name="lock" />
            <span>
              <strong>Only you can open it.</strong> We never see your main password, your passwords or your
              documents — so we can't reset your main password either.
            </span>
          </li>
          <li>
            <Icon name="shield" />
            <span>
              <strong>It locks by itself</strong> when you step away. Press the lock button any time to lock it
              yourself.
            </span>
          </li>
          <li>
            <Icon name="lifebuoy" />
            <span>
              <strong>You can always get back in</strong> with your backup words, a backup file, or another of your
              devices. Keep at least one of them safe.
            </span>
          </li>
        </ul>
        <button type="button" className="link" onClick={() => onGo("help")}>
          New here? Read the 2-minute guide →
        </button>
      </section>
    </div>
  );
}

interface Step {
  done: boolean;
  /** Still being checked (needs the network): show that, not a button. */
  pending?: boolean;
  icon: IconName;
  title: string;
  why: string;
  action: { label: string; go: () => void } | null;
}

function StepRow({ step }: { step: Step }) {
  return (
    <li className={step.done ? "step done" : "step"}>
      <span className="step-mark" aria-hidden>
        {step.done ? <Icon name="check" /> : <Icon name={step.icon} />}
      </span>
      <span className="step-body">
        <strong>{step.title}</strong>
        <span>{step.why}</span>
      </span>
      {step.done ? (
        <span className="badge ok">Done</span>
      ) : step.pending ? (
        <span className="badge">Checking…</span>
      ) : (
        step.action && (
          <button type="button" className="primary" onClick={step.action.go}>
            {step.action.label}
          </button>
        )
      )}
    </li>
  );
}

function Tile({ icon, label, value, onClick }: { icon: IconName; label: string; value: ReactNode; onClick: () => void }) {
  return (
    <button type="button" className="tile" onClick={onClick}>
      <Icon name={icon} />
      <span className="tile-value">{value}</span>
      <span className="tile-label">{label}</span>
    </button>
  );
}

function timeAgo(at: number): string {
  const s = Math.max(0, Math.round((Date.now() - at) / 1000));
  if (s < 60) return "just now";
  const m = Math.round(s / 60);
  if (m < 60) return `${m} min ago`;
  const h = Math.round(m / 60);
  if (h < 24) return `${h} h ago`;
  return `${Math.round(h / 24)} days ago`;
}
