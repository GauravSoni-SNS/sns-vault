import { useCallback, useEffect, useState } from "react";
import { call } from "../vault/client";

// The integrity alert (Part IV §3, step 2: "an unmissable warning naming the
// failed check").
//
// Three rules this component exists to keep:
//
//   1. **It is not a toast.** An integrity failure means the server is lying
//      about what the vault contains. It stays on screen until the person
//      dismisses it deliberately.
//   2. **It names the check.** "Sync failed" is not actionable. "V9" is, and it
//      is what a support conversation or a bug report needs.
//   3. **It says what was NOT done.** Nothing was applied locally. People need
//      to know their vault is intact before they can think about anything else.

const EXPLAIN: Record<string, string> = {
  V1: "The manifest's signature did not verify. It was not produced by this vault.",
  V2: "The manifest belongs to a different vault.",
  V3: "The server offered an older manifest than one this device has already accepted — a rollback.",
  V4: "The manifest does not link to the one this device last accepted. The history has been rewritten.",
  V5: "The manifest claims an older key generation than this vault uses.",
  V6: "The manifest carries key-derivation settings below the safe minimum.",
  V7: "The manifest was signed by a device that is not on the approved list.",
  V8: "This device is not on the manifest's approved device list.",
  V9: "The set of items the server sent does not match the set the manifest is signed over. Something was withheld or added.",
  V10: "An item this device held has vanished without a signed deletion.",
  F0: "A device attestation carried a signature that does not verify. The server altered or forged it.",
  F1: "Two devices have been shown different histories at the same point — a proven fork.",
  F2: "Another device's history is not an ancestor of this one — a proven fork.",
  F3: "The server did not return this device's own attestation unchanged.",
};

export function IntegrityAlert() {
  const [fault, setFault] = useState<{ check: string; message: string; at: number } | null>(null);
  const [headPersisted, setHeadPersisted] = useState(true);
  const [busy, setBusy] = useState(false);

  const refresh = useCallback(async () => {
    try {
      const s = await call("integrityState", undefined);
      setFault(s.fault);
      setHeadPersisted(s.headPersisted);
    } catch {
      /* the core may not be up yet; the banner is not the place to report that */
    }
  }, []);

  useEffect(() => {
    void refresh();
    const t = setInterval(refresh, 4000);
    return () => clearInterval(t);
  }, [refresh]);

  if (!fault) {
    if (headPersisted) return null;
    return (
      <div className="storage-notice" role="status">
        <span>
          <strong>This browser can't keep one extra safety record</strong> (private window?). Your vault is still
          locked and every item is still checked — only one rare kind of trick by the server would go unnoticed.
        </span>
      </div>
    );
  }

  return (
    <div className="integrity-alert" role="alert">
      <div>
        <strong>Saving online is paused for your safety.</strong>
        <p>
          The online copy didn't pass a safety check, so this device stopped talking to it. This can mean someone
          tampered with the server.
        </p>
        <p className="small">
          <strong>Nothing was changed on this device.</strong> Your vault is fine and you can keep using it here.
          Saving online stays paused until you press the button. If you didn't expect this, save a backup file now
          to be safe.
        </p>
        <details className="small">
          <summary>Technical details ({fault.check})</summary>
          <p>{EXPLAIN[fault.check] ?? fault.message}</p>
        </details>
        <p className="small muted">Detected {new Date(fault.at).toLocaleString()}.</p>
      </div>
      <button
        type="button"
        disabled={busy}
        onClick={async () => {
          setBusy(true);
          try {
            await call("clearIntegrityFault", undefined);
            await refresh();
          } finally {
            setBusy(false);
          }
        }}
      >
        I understand — try again
      </button>
    </div>
  );
}
