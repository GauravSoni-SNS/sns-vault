import { useCallback, useEffect, useRef, useState } from "react";
import { Banner } from "./components/Banner";
import { IntegrityAlert } from "./components/IntegrityAlert";
import { BackupPanel } from "./components/BackupPanel";
import { Door } from "./components/Door";
import { RecoveryKeyCard } from "./components/RecoveryKeyCard";
import { GuardianScreen } from "./screens/GuardianScreen";
import { RecoverScreen } from "./screens/RecoverScreen";
import { SignInScreen } from "./screens/SignInScreen";
import { SetupScreen } from "./screens/SetupScreen";
import { WelcomeScreen } from "./screens/WelcomeScreen";
import { UnlockScreen } from "./screens/UnlockScreen";
import { VaultScreen } from "./screens/VaultScreen";
import { startActivityReporting } from "./vault/activity";
import { call, onEvent } from "./vault/client";
import { clearOnLock } from "./vault/clipboard";
import { armForThisTab, forgetThisTab, resumeThisTab } from "./vault/resume";
import { inExtension } from "./vault/extension-bridge";
import type { LockReason, Status, UnlockInfo } from "./vault/protocol";
import { loadLockPolicy, loadPresencePolicy } from "./vault/settings";

type Phase =
  | { kind: "booting" }
  | { kind: "error"; message: string }

  | { kind: "setup" }
  | { kind: "locked"; reason: LockReason | null }
  | { kind: "recovering" }
  // This browser is a guardian for a vault held elsewhere. It holds no vault.
  | { kind: "guardian" }
  // A new browser opening a vault that already exists on another device.
  | { kind: "signin" }
  // New flow (2026-10-13): no vault on this device — Create account or Sign in.
  | { kind: "welcome" }
  // Restoring has to be reachable **without** an open vault. Someone restoring a
  // backup has usually lost the device, the passphrase, or both; putting the
  // only entry point inside the unlocked vault would mean it worked exactly when
  // it was not needed.
  | { kind: "restoring" }
  // A vault has just been created and its recovery key must be shown before
  // anything else happens. Not a dialog over the vault: a step, which is how a
  // key that must actually be written down should be presented.
  | { kind: "recovery-key"; words: string; info: UnlockInfo }
  | { kind: "unlocked"; info: UnlockInfo };

export function App() {
  const [status, setStatus] = useState<Status | null>(null);
  const [phase, setPhase] = useState<Phase>({ kind: "booting" });
  const phaseRef = useRef(phase);
  phaseRef.current = phase;
  const [lockWarningMs, setLockWarningMs] = useState(0);


  const refresh = useCallback(async () => {
    try {
      const s = await call("status", undefined);
      setStatus(s);
      // In the extension the vault keeps running behind its tab: after a
      // refresh, carry on where the person was instead of locking them out.
      if (s.unlocked) {
        const open = await call("resume", undefined);
        if (open) {
          setPhase({ kind: "unlocked", info: open });
          return;
        }
      }
      // On the website: this tab was refreshed while the vault was open. Reopen
      // it with the tab's own key instead of asking for the password (vault/resume.ts).
      if (s.exists && !s.guardianMode) {
        const resumed = await resumeThisTab();
        if (resumed) {
          await call("setLockPolicy", { policy: loadLockPolicy() });
          await call("setPresencePolicy", { policy: loadPresencePolicy() });
          await armForThisTab();
          setPhase({ kind: "unlocked", info: resumed });
          return;
        }
      }
      // A server copy counts as a vault: it can be opened with the passphrase.
      setPhase(
        s.guardianMode
          ? { kind: "guardian" }
          : s.exists || s.remoteAvailable
            ? { kind: "locked", reason: null }
            : { kind: "welcome" },
      );
    } catch (e) {
      // Storage can no longer cause this: the store falls back to memory. Anything
      // reaching here is a genuine core failure.
      setPhase({ kind: "error", message: e instanceof Error ? e.message : String(e) });
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  // The worker locks on its own timers; the page reacts to being told.
  useEffect(() => {
    const stopReporting = startActivityReporting();
    const off = onEvent((e) => {
      if (e.event === "locked") {
        // Anything copied from the vault goes with the keys — and this tab's resume key.
        void clearOnLock();
        // "shutdown" is this page going away — a refresh — so the tab keeps its key.
        if (e.reason !== "shutdown") forgetThisTab();
        setLockWarningMs(0);
        setPhase({ kind: "locked", reason: e.reason });
      } else if (e.event === "lockWarning") {
        setLockWarningMs(e.msRemaining);
      } else if (e.event === "unlocked" && inExtension) {
        // Opened elsewhere (the extension's login card). A tab still on the locked
        // screen follows; the tab that did the unlocking is already on its way.
        setTimeout(() => {
          if (phaseRef.current.kind === "locked") void refresh();
        }, 400);
      }
    });
    return () => {
      stopReporting();
      off();
    };
  }, []);

  const onUnlocked = async (info: UnlockInfo) => {
    await call("setLockPolicy", { policy: loadLockPolicy() });
    await call("setPresencePolicy", { policy: loadPresencePolicy() });
    await armForThisTab();
    setLockWarningMs(0);
    setPhase({ kind: "unlocked", info });
  };

  /**
   * A freshly created vault gets a recovery key immediately.
   *
   * Offering it later, from a settings page, means most people never get one —
   * and a vault with one way in is a vault one forgotten passphrase away from
   * being gone. If issuing it fails, the vault is still perfectly usable, so the
   * failure must not block entry; the keys page says it is missing.
   */
  const onCreated = async (info: UnlockInfo) => {
    await call("setLockPolicy", { policy: loadLockPolicy() });
    await call("setPresencePolicy", { policy: loadPresencePolicy() });
    await armForThisTab();
    setLockWarningMs(0);
    try {
      const { words } = await call("createRecoveryKey", {});
      setPhase({ kind: "recovery-key", words, info });
    } catch {
      setPhase({ kind: "unlocked", info });
    }
  };

  const onLock = async () => {
    void clearOnLock();
    forgetThisTab();
    await call("lock", { reason: "manual" });
    setLockWarningMs(0);
    setPhase({ kind: "locked", reason: "manual" });
  };

  const stayUnlocked = async () => {
    await call("touch", undefined);
    setLockWarningMs(0);
  };

  return (
    <div className="shell">
      {status && <Banner level={status.ladderLevel} dataClass={status.dataClass} />}
      <IntegrityAlert />
      {status && !status.persistent && (
        <div className="storage-notice" role="status">
          <span>
            <strong>Not saving.</strong> This browser will not let the vault store data, so everything here is kept
            in memory only and disappears when you close the tab.
          </span>
          <button
            type="button"
            onClick={async () => {
              const r = await call("storageRetry", undefined);
              if (r.persistent) location.reload();
              else await refresh();
            }}
          >
            Retry
          </button>
        </div>
      )}
      {phase.kind === "unlocked" && lockWarningMs > 0 && (
        <div className="lock-countdown" role="alert">
          <span>Locking in {Math.ceil(lockWarningMs / 1000)}s — no activity.</span>
          <button type="button" onClick={stayUnlocked}>
            Stay unlocked
          </button>
        </div>
      )}
      {phase.kind === "booting" && <div className="center muted">Starting vault core…</div>}
      {phase.kind === "error" && (
        <div className="center">
          <div className="card narrow">
            <h1>The vault core failed to start</h1>
            <p className="error">{phase.message}</p>
            <p className="muted small">
              This is the cryptographic core itself, not storage. WebAssembly is probably blocked in this browser.
            </p>
            <button type="button" className="primary" onClick={() => void refresh()}>
              Try again
            </button>
          </div>
        </div>
      )}
      {phase.kind === "welcome" && (
        <WelcomeScreen
          onCreate={() => setPhase({ kind: "setup" })}
          onSignIn={() => setPhase({ kind: "signin" })}
          onRestore={() => setPhase({ kind: "restoring" })}
          onGuardian={() => setPhase({ kind: "guardian" })}
        />
      )}
      {phase.kind === "setup" && (
        <SetupScreen
          onCreated={onCreated}
          onSignIn={() => setPhase({ kind: "signin" })}
          onBack={() => setPhase({ kind: "welcome" })}
        />
      )}
      {phase.kind === "signin" && (
        <SignInScreen
          onOpened={onUnlocked}
          onBack={() => setPhase({ kind: "welcome" })}
          onCreate={() => setPhase({ kind: "setup" })}
        />
      )}
      {phase.kind === "guardian" && <GuardianScreen onLeave={() => setPhase({ kind: "welcome" })} />}
      {phase.kind === "recovery-key" && (
        <Door
          title="One last thing"
          tagline="Your vault is ready. Write down its backup words — it is the only way back in if you forget your main password."
          dial="open"
          dialStatus="Vault created"
          showPromises={false}
        >
          <RecoveryKeyCard
            words={phase.words}
            title="Step 2 of 2 · Your backup words"
            onDone={() => setPhase({ kind: "unlocked", info: phase.info })}
          />
        </Door>
      )}
      {phase.kind === "restoring" && (
        <Door
          title="Restore a backup"
          tagline="A backup file and its password are all you need. No account, no server, no old device."
          showPromises={false}
        >
          <BackupPanel onClose={() => void refresh()} onRestored={() => window.location.reload()} />
        </Door>
      )}
      {phase.kind === "recovering" && (
        <RecoverScreen onFinished={() => void refresh()} onCancel={() => void refresh()} />
      )}
      {phase.kind === "locked" && (
        <UnlockScreen
          reason={phase.reason}
          fromServer={status !== null && !status.exists && status.remoteAvailable}
          onUnlocked={onUnlocked}
          onWiped={refresh}
          onRecover={() => setPhase({ kind: "recovering" })}
          onRestore={() => setPhase({ kind: "restoring" })}
        />
      )}
      {phase.kind === "unlocked" && <VaultScreen info={phase.info} onLock={onLock} />}
    </div>
  );
}
