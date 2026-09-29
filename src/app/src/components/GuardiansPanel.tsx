import { type FormEvent, useCallback, useEffect, useState } from "react";
import { call, passphraseBytes } from "../vault/client";
import { PRESENCE_REQUIRED, type RosterRow } from "../vault/protocol";
import { Sas, shortFingerprint } from "./DevicesPanel";
import { Icon } from "./Icon";
import { PresencePrompt } from "./PresencePrompt";
import { RecoveryKeyCard } from "./RecoveryKeyCard";

// Guardians (Part IX).
//
// A guardian is a second device that holds no vault. Items you guard can only
// be opened when a guardian approves — after showing you exactly which item and
// which device is asking. That is what stops software on this computer from
// quietly opening them, even with the vault unlocked.

type Step = { kind: "list" } | { kind: "code"; code: string; since: number } | { kind: "sas"; code: string; sas: string };

export function GuardiansPanel() {
  const [roster, setRoster] = useState<RosterRow[]>([]);
  const [summary, setSummary] = useState({ guardians: 0, guarded: 0, needingRecoveryRewrap: 0 });
  const [signedIn, setSignedIn] = useState(false);
  const [approved, setApproved] = useState(false);
  const [step, setStep] = useState<Step>({ kind: "list" });
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [lost, setLost] = useState(false);
  const [words, setWords] = useState("");
  const [lostPass, setLostPass] = useState("");
  const [newWords, setNewWords] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const [confirmRemove, setConfirmRemove] = useState<string | null>(null);
  const [retry, setRetry] = useState<(() => Promise<void>) | null>(null);

  const refresh = useCallback(async () => {
    try {
      const s = await call("deviceState", undefined);
      setRoster(s.roster);
      setSignedIn(s.signedIn);
      setApproved(s.standing === "approved");
      setSummary(await call("guardianSummary", undefined));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  // Waiting for the guardian to type the code.
  useEffect(() => {
    if (step.kind !== "code") return;
    const t = setInterval(async () => {
      try {
        const r = await call("pairPoll", undefined);
        if (r.sas) setStep({ kind: "sas", code: step.code, sas: r.sas });
      } catch {
        /* keep waiting */
      }
    }, 2000);
    return () => clearInterval(t);
  }, [step]);

  async function run(fn: () => Promise<void>) {
    setBusy(true);
    setError(null);
    try {
      await fn();
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      // Granting trust needs the passphrase typed recently; ask, then carry on.
      if (msg === PRESENCE_REQUIRED) setRetry(() => fn);
      else setError(msg);
    } finally {
      setBusy(false);
    }
  }

  const guardians = roster.filter((r) => r.role === 2);

  function downgrade(e: FormEvent) {
    e.preventDefault();
    if (!lostPass) return;
    const bytes = passphraseBytes(lostPass);
    setLostPass("");
    void run(async () => {
      const out = await call("downgradeWithRecovery", { words, passphrase: bytes }, [bytes.buffer]);
      setWords("");
      setLost(false);
      setNote(
        `${out.count} guarded item${out.count === 1 ? "" : "s"} opened with your recovery key and returned to standard protection. ` +
          `${out.guardiansRemoved} guardian${out.guardiansRemoved === 1 ? " was" : "s were"} removed, and your vault key was rotated to generation ${out.keyGeneration}.`,
      );
      setNewWords(out.words);
      await refresh();
    });
  }

  if (newWords) {
    // The recovery key was just used, so it has been replaced. The old words
    // are dead; these are the only ones that work now.
    return <RecoveryKeyCard words={newWords} title="Your new recovery key" onDone={() => setNewWords(null)} />;
  }

  return (
    <div className="stack" style={{ maxWidth: 640 }}>
      <div className="page-head">
        <span className="eyebrow">Protection</span>
        <h1>Guardians</h1>
        <p>
          A guardian is a second device — a phone or another computer — that must approve every time a guarded item
          is opened. Malware on this computer cannot open a guarded item, even with your vault unlocked.
        </p>
      </div>

      {error && <p className="error">{error}</p>}
      {retry && (
        <PresencePrompt
          reason="A guardian decides who opens your guarded items. Enter your master passphrase before adding one, so an unlocked screen left unattended is not enough."
          onConfirmed={() => {
            const fn = retry;
            setRetry(null);
            void run(fn);
          }}
          onCancel={() => setRetry(null)}
        />
      )}
      {note && <p className="hint warn">{note}</p>}

      <section className="card stats">
        <div>
          <strong>{summary.guardians}</strong>
          <span>guardian{summary.guardians === 1 ? "" : "s"}</span>
        </div>
        <div>
          <strong>{summary.guarded}</strong>
          <span>guarded item{summary.guarded === 1 ? "" : "s"}</span>
        </div>
        <div className={summary.guardians < 2 ? "warn-stat" : ""}>
          <strong>{summary.guardians >= 2 ? "Resilient" : summary.guardians === 1 ? "One point of loss" : "—"}</strong>
          <span>{summary.guardians >= 2 ? "losing one guardian is survivable" : "add a second guardian"}</span>
        </div>
      </section>

      {summary.needingRecoveryRewrap > 0 && (
        <p className="hint warn">
          {summary.needingRecoveryRewrap} guarded item{summary.needingRecoveryRewrap === 1 ? " is" : "s are"} still tied to
          an earlier recovery key. Open each once with a guardian and it moves to your current one.
        </p>
      )}

      {step.kind === "list" && (
        <section className="card">
          <div className="title-row">
            <h2 style={{ margin: 0 }}>Your guardians</h2>
            <button
              type="button"
              className="primary"
              disabled={busy || !signedIn || !approved}
              onClick={() => run(async () => { const { code } = await call("pairOpen", undefined); setStep({ kind: "code", code, since: Date.now() }); })}
            >
              <Icon name="plus" /> Add a guardian
            </button>
          </div>
          {!signedIn && <p className="hint">Sign in under Sync first — guardians talk to this device through your account.</p>}
          {signedIn && !approved && <p className="hint">Only an approved device can add guardians. See Devices.</p>}
          {guardians.length === 0 ? (
            <p className="muted" style={{ marginTop: 14 }}>
              No guardians yet. Two are recommended: then losing one never locks you out.
            </p>
          ) : (
            <ul className="ledger">
              {guardians.map((g) => (
                <li key={g.pubkey}>
                  <span className="icon">
                    <Icon name="guardian" />
                  </span>
                  <span className="body">
                    <strong>{g.name || "Guardian"}</strong>
                    <span className="mono">{shortFingerprint(g.fingerprint)}</span>
                  </span>
                  <span className={`badge ${g.standing === "approved" ? "ok" : "danger"}`}>{g.standing === "approved" ? "Active" : g.standing}</span>
                  {g.standing !== "revoked" && confirmRemove !== g.pubkey && (
                    <button type="button" className="danger-ghost" disabled={busy} onClick={() => setConfirmRemove(g.pubkey)}>
                      Remove
                    </button>
                  )}
                  {confirmRemove === g.pubkey && (
                    <div className="danger-zone" style={{ flexBasis: "100%" }}>
                      <p className="small">
                        {summary.guardians <= 1 && summary.guarded > 0 ? (
                          <>
                            <strong>This is your only guardian.</strong> Your {summary.guarded} guarded item
                            {summary.guarded === 1 ? "" : "s"} will then open only with your 24-word recovery key. Removal is
                            permanent — this guardian cannot be restored, only paired again.
                          </>
                        ) : (
                          <>Removal is permanent — this guardian cannot be restored, only paired again.</>
                        )}
                      </p>
                      <div className="row wrap">
                        <button
                          type="button"
                          className="danger"
                          disabled={busy}
                          onClick={() =>
                            run(async () => {
                              await call("revokeDevice", { pubkey: g.pubkey, guardian: true });
                              setConfirmRemove(null);
                              await refresh();
                            })
                          }
                        >
                          Yes, remove guardian
                        </button>
                        <button type="button" disabled={busy} onClick={() => setConfirmRemove(null)}>
                          Cancel
                        </button>
                      </div>
                    </div>
                  )}
                </li>
              ))}
            </ul>
          )}
        </section>
      )}

      {step.kind === "code" && (
        <section className="request">
          <div className="request-head">Pair a guardian — step 1 of 2</div>
          <div className="request-body">
            <ol className="steps">
              <li>On the other device, open SNS Vault in its browser.</li>
              <li>
                Choose <strong>“Use this browser as a guardian”</strong>.
              </li>
              <li>Type this code:</li>
            </ol>
            <div className="pair-code">{step.code}</div>
            <p className="small muted">The code works once and expires in ten minutes. Waiting for the guardian…</p>
            <button type="button" onClick={() => run(async () => { await call("pairCancel", undefined); setStep({ kind: "list" }); })}>
              Cancel
            </button>
          </div>
        </section>
      )}

      {step.kind === "sas" && (
        <section className="request">
          <div className="request-head">Pair a guardian — step 2 of 2</div>
          <div className="request-body">
            <p>Both screens now show six digits. They must be identical.</p>
            <Sas digits={step.sas} />
            <label>
              Name this guardian <span className="muted">(optional)</span>
              <input value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. My phone" maxLength={60} autoFocus />
            </label>
            <div className="row wrap">
              <button
                type="button"
                className="primary big"
                disabled={busy}
                onClick={() =>
                  run(async () => {
                    await call("pairConfirm", { name: name.trim() || "My guardian" });
                    setName("");
                    setStep({ kind: "list" });
                    setNote("Guardian added. Confirm on the guardian too, then guard an item from its page.");
                    await refresh();
                  })
                }
              >
                <Icon name="check" /> They match — add guardian
              </button>
              <button type="button" className="danger-ghost" disabled={busy} onClick={() => run(async () => { await call("pairCancel", undefined); setStep({ kind: "list" }); })}>
                They don't match — stop
              </button>
            </div>
            <p className="hint">If the digits differ, stop. Someone may be trying to put their own device in the middle.</p>
          </div>
        </section>
      )}

      <section className="card">
        <span className="eyebrow">If you lose your guardians</span>
        <p className="small">
          Your 24-word recovery key is the guardian of last resort. With it, every guarded item can be opened and
          returned to standard protection — no guardian needed.
        </p>
        {!lost ? (
          <button type="button" className="link" onClick={() => setLost(true)}>
            I've lost my guardians — open guarded items with my recovery key
          </button>
        ) : (
          <form onSubmit={downgrade}>
            <div className="danger-zone">
              <p className="small">
                This opens every guarded item your recovery key can open and returns it to standard protection. Then,
                because the recovery key has been used, <strong>all your guardians are removed</strong>, your vault key
                is rotated, and you are given a <strong>new</strong> recovery key — the old words stop working.
              </p>
              {summary.needingRecoveryRewrap > 0 && (
                <p className="small">
                  <strong>
                    {summary.needingRecoveryRewrap} guarded item{summary.needingRecoveryRewrap === 1 ? " is" : "s are"} tied
                    to an earlier recovery key
                  </strong>{" "}
                  and will not open with this one. If you still have a guardian, open{" "}
                  {summary.needingRecoveryRewrap === 1 ? "it" : "them"} with the guardian first.
                </p>
              )}
            </div>
            <label>
              Recovery key
              <textarea rows={3} value={words} onChange={(e) => setWords(e.target.value)} autoComplete="off" spellCheck={false} />
            </label>
            <label>
              Your current passphrase
              <input type="password" autoComplete="current-password" value={lostPass} onChange={(e) => setLostPass(e.target.value)} />
            </label>
            <div className="row wrap">
              <button type="submit" className="primary" disabled={busy || !lostPass || words.trim().split(/\s+/).length !== 24}>
                {busy ? "Opening and rotating…" : "Open, un-guard and rotate"}
              </button>
              <button type="button" onClick={() => (setLost(false), setWords(""), setLostPass(""))}>
                Cancel
              </button>
            </div>
          </form>
        )}
        <p className="hint">
          Without guardians and without the recovery key, guarded items cannot be opened by anyone. Your other items
          stay available.
        </p>
      </section>
    </div>
  );
}
