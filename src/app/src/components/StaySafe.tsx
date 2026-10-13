import { useEffect, useState } from "react";
import { call } from "../vault/client";
import { loadLastBackupAt } from "../vault/settings";
import { Icon, type IconName } from "./Icon";

// "3 steps so you never lose anything" (new flow, 2026-10-13): backup words,
// online copy, backup file. Shown as one line at the top of Passwords and as
// the checklist at the top of Safety — the same facts, never two versions.

export type StaySafePlace = "keys" | "sync" | "backup";

interface Step {
  id: StaySafePlace;
  icon: IconName;
  title: string;
  /** Shown while not done. */
  why: string;
  /** Shown once done. */
  doneText: string;
  action: string;
  done: boolean | null; // null: still checking
}

const DAY = 24 * 60 * 60 * 1000;
/** A backup older than this no longer counts as having one. */
const BACKUP_STALE_DAYS = 30;

export function useStaySafe(): Step[] {
  const [hasWords, setHasWords] = useState<boolean | null>(null);
  const [online, setOnline] = useState<{ on: boolean; at: number | null } | null>(null);
  const lastBackupAt = loadLastBackupAt();
  const backupFresh = lastBackupAt !== null && Date.now() - lastBackupAt < BACKUP_STALE_DAYS * DAY;

  useEffect(() => {
    let live = true;
    call("recoveryState", undefined).then(
      (r) => live && setHasWords(r.hasKey),
      () => live && setHasWords(false),
    );
    const check = () =>
      call("syncState", undefined).then(
        (r) => live && setOnline({ on: r.authenticated, at: r.lastSyncAt }),
        () => live && setOnline({ on: false, at: null }),
      );
    void check();
    // Right after a refresh the sign-in state can read late; look again soon.
    const soon = setTimeout(check, 2_000);
    const t = setInterval(check, 15_000);
    return () => {
      live = false;
      clearTimeout(soon);
      clearInterval(t);
    };
  }, []);

  return [
    {
      id: "keys",
      icon: "lifebuoy",
      title: hasWords ? "Backup words written down" : "Write down your backup words",
      why: "If you forget your main password, these 24 words are the only way back in.",
      doneText: "Lost the paper? You can get new words any time.",
      action: hasWords ? "Get new words" : "Get my backup words",
      done: hasWords,
    },
    {
      id: "sync",
      icon: "sync",
      title: online?.on ? "Saved online" : "Turn on the online copy",
      why: "Turn on your online copy so nothing is lost if this device breaks.",
      doneText: online?.at ? `Last saved ${new Date(online.at).toLocaleString()}.` : "Your changes are saved online by themselves.",
      action: online?.on ? "Manage" : "Turn it on",
      done: online === null ? null : online.on,
    },
    {
      id: "backup",
      icon: "archive",
      title: backupFresh ? "Backup file saved" : lastBackupAt ? "Save a new backup file" : "Save a backup file",
      why:
        lastBackupAt && !backupFresh
          ? `Your last backup file is ${Math.floor((Date.now() - lastBackupAt) / DAY)} days old.`
          : "One locked file you keep yourself — on a USB stick, for example.",
      doneText: lastBackupAt ? `Saved ${new Date(lastBackupAt).toLocaleDateString()}. Save a new one now and then.` : "",
      action: "Save backup file",
      done: backupFresh,
    },
  ];
}

/** One line at the top of Passwords. Hidden once all three are done. */
export function StaySafeBar({ onOpen }: { onOpen: (place: StaySafePlace) => void }) {
  const steps = useStaySafe();
  if (steps.some((s) => s.done === null)) return null;
  const done = steps.filter((s) => s.done).length;
  const next = steps.find((s) => !s.done);
  if (!next) return null;
  return (
    <div className="stay-safe-bar" role="status">
      <span>
        <strong>Stay safe · {done} of 3 done.</strong> Next: {next.action.toLowerCase()}.
      </span>
      <button type="button" className="primary" onClick={() => onOpen(next.id)}>
        {next.action}
      </button>
    </div>
  );
}

/** The checklist at the top of Safety. */
export function StaySafeChecklist({ onOpen }: { onOpen: (place: StaySafePlace) => void }) {
  const steps = useStaySafe();
  return (
    <ul className="stay-safe-list">
      {steps.map((s) => (
        <li key={s.id} className={s.done ? "done" : s.done === false ? "todo" : ""}>
          <span className="stay-safe-mark" aria-label={s.done ? "Done" : "Not done"}>
            {s.done ? <Icon name="check" /> : <Icon name={s.icon} />}
          </span>
          <span className="stay-safe-text">
            <strong>{s.title}</strong>
            <span>{s.done ? s.doneText : s.why}</span>
          </span>
          {s.done === null ? (
            <span className="badge">Checking…</span>
          ) : (
            <button type="button" className={s.done ? "" : "primary"} onClick={() => onOpen(s.id)}>
              {s.action}
            </button>
          )}
        </li>
      ))}
    </ul>
  );
}
