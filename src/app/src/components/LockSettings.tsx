import { useEffect, useState } from "react";
import { call } from "../vault/client";
import { clearOnLock } from "../vault/clipboard";
import { CLIPBOARD_TTL_CHOICES_MS, IDLE_CHOICES_MS, type LockPolicy, type PresencePolicy } from "../vault/protocol";
import {
  type ThemeChoice,
  loadClipboardTtlMs,
  loadLockPolicy,
  loadPresencePolicy,
  loadTheme,
  saveClipboardTtlMs,
  saveLockPolicy,
  savePresencePolicy,
  saveTheme,
} from "../vault/settings";

const label = (ms: number) => (ms >= 60_000 ? `${Math.round(ms / 60_000)} min` : `${Math.round(ms / 1000)} s`);

export function LockSettings({ onClose }: { onClose: () => void }) {
  const [policy, setPolicy] = useState<LockPolicy>(loadLockPolicy);
  const [ttl, setTtl] = useState<number>(loadClipboardTtlMs);
  const [cleared, setCleared] = useState(false);
  const [storage, setStorage] = useState<{ persistent: boolean; reason: string | null } | null>(null);
  const [repairing, setRepairing] = useState(false);
  const [confirmRepair, setConfirmRepair] = useState(false);
  const [presence, setPresence] = useState<PresencePolicy>(loadPresencePolicy);
  const [theme, setTheme] = useState<ThemeChoice>(loadTheme);

  async function applyPresence(next: PresencePolicy) {
    setPresence(next);
    savePresencePolicy(next);
    await call("setPresencePolicy", { policy: next });
  }

  useEffect(() => {
    let live = true;
    void call("storageStatus", undefined)
      .then((p) => live && setStorage(p))
      .catch(() => {});
    return () => {
      live = false;
    };
  }, []);

  async function apply(next: LockPolicy) {
    setPolicy(next);
    saveLockPolicy(next);
    await call("setLockPolicy", { policy: next });
  }

  return (
    <div className="card narrow settings">
      <span className="eyebrow">Appearance</span>
      <div className="tabs" role="radiogroup" aria-label="Theme">
        {(["system", "light", "dark"] as ThemeChoice[]).map((t) => (
          <button
            key={t}
            type="button"
            role="radio"
            aria-checked={theme === t}
            className={theme === t ? "tab active" : "tab"}
            onClick={() => {
              setTheme(t);
              saveTheme(t);
            }}
          >
            {t === "system" ? "Match my device" : t === "light" ? "Ivory" : "Lacquer"}
          </button>
        ))}
      </div>

      <div className="divider" />
      <span className="eyebrow">Showing passwords</span>
      <h2>Confirm it's you</h2>
      <label className="check">
        <input
          type="checkbox"
          checked={presence.enabled}
          onChange={(e) => void applyPresence({ ...presence, enabled: e.target.checked })}
        />
        <span>
          Ask for my master passphrase before showing or copying a password, at most once every{" "}
          {Math.round(presence.graceMs / 60_000)} minutes.
        </span>
      </label>
      <p className="hint">
        This stops someone using your computer while you are away from it. It does not stop software already running
        on it — for that, guard the item.
      </p>

      <div className="divider" />
      <h2>Auto-lock</h2>

      <label>
        Lock after inactivity
        <select
          value={policy.idleMs}
          onChange={(e) => void apply({ ...policy, idleMs: Number(e.target.value) })}
        >
          {IDLE_CHOICES_MS.map((ms) => (
            <option key={ms} value={ms}>
              {label(ms)}
            </option>
          ))}
        </select>
      </label>

      <label className="check">
        <input
          type="checkbox"
          checked={policy.hiddenMs > 0}
          onChange={(e) => void apply({ ...policy, hiddenMs: e.target.checked ? 2 * 60_000 : 0 })}
        />
        <span>Also lock 2 minutes after this tab goes into the background</span>
      </label>

      <p className="muted small">
        There is no "never lock" setting. The timer runs inside the vault worker, not on the page, so it keeps
        counting when the tab is throttled — which is exactly when the computer tends to be unattended.
      </p>
      <p className="muted small">
        Locking wipes the vault key and every decrypted record from memory. Closing the tab has the same effect.
      </p>

      <div className="divider" />

      <h2>Clipboard</h2>

      <label>
        Clear a copied password after
        <select
          value={ttl}
          onChange={(e) => {
            const ms = Number(e.target.value);
            setTtl(ms);
            saveClipboardTtlMs(ms);
          }}
        >
          {CLIPBOARD_TTL_CHOICES_MS.map((ms) => (
            <option key={ms} value={ms}>
              {label(ms)}
            </option>
          ))}
        </select>
      </label>

      <button
        type="button"
        onClick={async () => {
          await navigator.clipboard.writeText("");
          await clearOnLock();
          setCleared(true);
          setTimeout(() => setCleared(false), 1500);
        }}
      >
        {cleared ? "Clipboard cleared" : "Clear clipboard now"}
      </button>

      <p className="muted small">
        The clipboard is also cleared when the vault locks. A copied password is only cleared if it is still the
        clipboard's contents — if you copied something else in the meantime, yours is left alone.
      </p>
      <p className="muted small">
        <strong>What a web page cannot do:</strong> Windows Clipboard History (Win+V) and Cloud Clipboard keep their
        own copy, and a browser cannot ask them not to. The desktop build sets the exclusion flags that stop this. If
        you use clipboard history, prefer Show over Copy.
      </p>

      <div className="divider" />

      <h2>Local storage</h2>

      <div className="field">
        <dt>Status</dt>
        <dd>
          {storage === null && "checking…"}
          {storage?.persistent === true && "Saving normally to this browser."}
          {storage?.persistent === false && "Not saving — running from memory."}
        </dd>
      </div>

      {storage && !storage.persistent && (
        <>
          <p className="muted small">{storage.reason}</p>
          <p className="muted small">
            The vault works, but nothing survives closing the tab. Common causes: a private window, site data
            blocked for this address, or a damaged database. Deleting below fixes the last of those.
          </p>
          {!confirmRepair ? (
            <button type="button" className="danger-ghost" onClick={() => setConfirmRepair(true)}>
              Repair local storage
            </button>
          ) : (
            <div className="danger-zone">
              <p>
                Repairing deletes the vault stored in this browser and reloads. If it has never been synced and you
                have no backup, <strong>its contents are gone</strong>.
              </p>
              <div className="row">
                <button type="button" onClick={() => setConfirmRepair(false)} disabled={repairing}>
                  Cancel
                </button>
                <button
                  type="button"
                  className="danger"
                  disabled={repairing}
                  onClick={async () => {
                    setRepairing(true);
                    await call("storageRepair", undefined);
                    location.reload();
                  }}
                >
                  {repairing ? "Repairing…" : "Delete and reload"}
                </button>
              </div>
            </div>
          )}
        </>
      )}

      <button type="button" className="primary" onClick={onClose}>
        Done
      </button>
    </div>
  );
}
