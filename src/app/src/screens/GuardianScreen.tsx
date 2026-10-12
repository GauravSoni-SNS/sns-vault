import { type FormEvent, useCallback, useEffect, useState } from "react";
import { Door } from "../components/Door";
import { Sas, shortFingerprint } from "../components/DevicesPanel";
import { Icon, Logo } from "../components/Icon";
import { call } from "../vault/client";
import type { GuardianRequest } from "../vault/protocol";

// Guardian mode (Part IX §3).
//
// This browser holds no vault and never will. It holds one key pair and waits.
// When a request arrives it has already been checked — sealed to this guardian,
// signed by a device that chains back to the one this guardian paired with, in
// a roster signed by the vault — and only then is it shown, in full: which
// item, which device, how many requests today. Approving needs the two digits
// on the requesting screen, so it cannot be a blind tap.

type Status = Awaited<ReturnType<typeof statusCall>>;
const statusCall = () => call("guardianStatus", undefined);

export function GuardianScreen({ onLeave }: { onLeave: () => void }) {
  const [status, setStatus] = useState<Status | null>(null);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    try {
      setStatus(await statusCall());
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  if (!status) return <div className="center muted">Loading…</div>;
  if (!status.exists) return <GuardianSetup onDone={refresh} onLeave={onLeave} />;
  if (!status.paired || !status.signedIn) return <GuardianPair status={status} onDone={refresh} />;
  return <GuardianInbox status={status} onChanged={refresh} error={error} />;
}

function GuardianSetup({ onDone, onLeave }: { onDone: () => void; onLeave: () => void }) {
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await call("guardianCreate", { name: name || "Guardian" });
      onDone();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setBusy(false);
    }
  }

  return (
    <Door
      title="Become a guardian"
      tagline="This device will approve — or refuse — every opening of your guarded items. It never holds your vault."
      showPromises={false}
    >
      <form className="card" onSubmit={submit}>
        <span className="eyebrow">Guardian setup</span>
        <h2>Use this browser as a guardian</h2>
        <p className="muted">
          A guardian is best on a different device from your vault — your phone, or another computer. Malware on the
          computer that holds your vault cannot approve requests here.
        </p>
        <label>
          Name this guardian
          <input value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. My phone" maxLength={60} autoFocus />
        </label>
        {error && <p className="error">{error}</p>}
        <div className="row">
          <button type="submit" className="primary big block" disabled={busy}>
            {busy ? "Creating keys…" : "Set up guardian"}
          </button>
        </div>
        <div className="divider" />
        <button type="button" className="link" onClick={onLeave}>
          No — I want to create or open a vault in this browser
        </button>
      </form>
    </Door>
  );
}

function GuardianPair({ status, onDone }: { status: Status; onDone: () => void }) {
  const [code, setCode] = useState("");
  const [sas, setSas] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function redeem(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      setSas((await call("guardianRedeem", { code })).sas);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function confirm(matches: boolean) {
    setBusy(true);
    try {
      await call("guardianConfirm", { matches });
      if (!matches) {
        setSas(null);
        setCode("");
        setError("Pairing stopped. Start again from your vault device if you still want to add this guardian.");
      } else onDone();
    } finally {
      setBusy(false);
    }
  }

  return (
    <Door title={status.name} tagline="Pair this guardian with your vault." showPromises={false}>
      {!sas ? (
        <form className="card" onSubmit={redeem}>
          <span className="eyebrow">Step 1 of 2</span>
          <h2>Enter the pairing code</h2>
          <p className="muted">
            On your vault device, open <strong>Guardians → Add a guardian</strong>. Type the code it shows.
          </p>
          {status.paired && !status.signedIn && (
            <p className="hint warn">This guardian's connection has expired. Pair it again to keep answering requests.</p>
          )}
          <label>
            Pairing code
            <input
              value={code}
              onChange={(e) => setCode(e.target.value.toUpperCase())}
              placeholder="ABCD-EFGH"
              autoComplete="off"
              spellCheck={false}
              className="code-input"
              autoFocus
            />
          </label>
          {error && <p className="error">{error}</p>}
          <div className="row">
            <button type="submit" className="primary big block" disabled={busy || code.replace(/[^A-Z0-9]/gi, "").length < 8}>
              {busy ? "Checking…" : "Continue"}
            </button>
          </div>
          <p className="hint mono">This guardian: {shortFingerprint(status.fingerprint)}</p>
        </form>
      ) : (
        <div className="card">
          <span className="eyebrow">Step 2 of 2</span>
          <h2>Do the digits match?</h2>
          <p className="muted">Your vault device is showing six digits. They must be exactly these:</p>
          <Sas digits={sas} />
          <div className="row wrap">
            <button type="button" className="primary big" disabled={busy} onClick={() => confirm(true)}>
              <Icon name="check" /> They match
            </button>
            <button type="button" className="danger-ghost" disabled={busy} onClick={() => confirm(false)}>
              They don't match
            </button>
          </div>
          <p className="hint">If they differ, someone may be trying to put their own device in the middle. Stop.</p>
        </div>
      )}
    </Door>
  );
}

function GuardianInbox({ status, onChanged, error: outerError }: { status: Status; onChanged: () => void; error: string | null }) {
  const [requests, setRequests] = useState<GuardianRequest[]>([]);
  const [lockedOut, setLockedOut] = useState(status.lockedOut);
  const [rejected, setRejected] = useState(0);
  const [digits, setDigits] = useState<Record<string, string>>({});
  const [error, setError] = useState<string | null>(outerError);
  const [now, setNow] = useState(Date.now());

  const poll = useCallback(async () => {
    try {
      const r = await call("guardianInbox", undefined);
      setRequests(r.requests);
      setLockedOut(r.lockedOut);
      if (r.rejected) {
        setRejected((n) => n + r.rejected);
        // Refusals are written to the activity log; show them now, not later.
        onChanged();
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
    setNow(Date.now());
  }, [onChanged]);

  useEffect(() => {
    void poll();
    const t = setInterval(poll, 2000);
    return () => clearInterval(t);
  }, [poll]);

  async function decide(requestId: string, approve: boolean) {
    setError(null);
    try {
      await call("guardianDecide", { requestId, approve, digits: digits[requestId] ?? "" });
      setRequests((rs) => rs.filter((r) => r.requestId !== requestId));
      onChanged();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  return (
    <div className="guardian">
      <header className="guardian-bar">
        <div className="brand">
          <Logo />
          <span>
            {status.name}
            <small>Guardian</small>
          </span>
        </div>
        <span className="badge ok">
          <span className="live-dot" /> Listening
        </span>
      </header>

      <main className="guardian-main">
        {lockedOut && (
          <div className="integrity-alert" role="alert">
            <div>
              <strong>Too many requests — every one was refused.</strong>
              <p className="small">
                More than five requests arrived within a minute. That is what software trying to open your vault item by
                item looks like. If this wasn't you, that device may be infected: remove it (Safety → Your devices) and
                change all the locks (Safety → Backup words).
              </p>
            </div>
            <button type="button" onClick={async () => { await call("guardianClearLockout", undefined); setLockedOut(false); onChanged(); }}>
              I understand — resume
            </button>
          </div>
        )}

        {error && <p className="error">{error}</p>}
        {rejected > 0 && (
          <p className="hint warn">
            {rejected} request{rejected === 1 ? " was" : "s were"} refused automatically because {rejected === 1 ? "it" : "they"} did
            not verify. That should never happen by accident — see the activity below.
          </p>
        )}

        {requests.length === 0 ? (
          <div className="empty-state" style={{ marginTop: 40 }}>
            <Icon name="guardian" />
            <h2>Nothing to approve</h2>
            <p>Keep this page open. When one of your devices asks to open a guarded item, it will appear here.</p>
          </div>
        ) : (
          requests.map((r) => {
            const left = Math.max(0, Math.ceil((r.issuedAt + 60_000 - now) / 1000));
            return (
              <section key={r.requestId} className="request">
                <div className="request-head">Approve access?</div>
                <div className="request-body">
                  <dl>
                    <div className="field">
                      <dt>Item</dt>
                      <dd>
                        <strong>{r.itemTitle}</strong>
                      </dd>
                    </div>
                    <div className="field">
                      <dt>Device</dt>
                      <dd>
                        {r.deviceName} <span className="muted">({r.platform || "web"})</span>
                      </dd>
                    </div>
                    <div className="field">
                      <dt>When</dt>
                      <dd>{new Date(r.issuedAt).toLocaleTimeString()} · expires in {left}s</dd>
                    </div>
                    <div className="field">
                      <dt>Requests today</dt>
                      <dd>{r.today}</dd>
                    </div>
                    {r.dual && (
                      <div className="field">
                        <dt>Dual control</dt>
                        <dd>{r.otherGuardian ?? "Your other guardian"} must approve too.</dd>
                      </div>
                    )}
                  </dl>
                  <div className="number-match">
                    <label style={{ margin: 0 }}>
                      Type the two digits shown on the requesting device
                      <input
                        inputMode="numeric"
                        maxLength={2}
                        value={digits[r.requestId] ?? ""}
                        onChange={(e) => setDigits((d) => ({ ...d, [r.requestId]: e.target.value.replace(/\D/g, "") }))}
                        aria-label="Two digits from the requesting device"
                      />
                    </label>
                  </div>
                  <div className="row wrap">
                    <button
                      type="button"
                      className="primary big"
                      disabled={(digits[r.requestId] ?? "").length !== 2 || lockedOut}
                      onClick={() => decide(r.requestId, true)}
                    >
                      <Icon name="check" /> Approve
                    </button>
                    <button type="button" className="danger-ghost big" onClick={() => decide(r.requestId, false)}>
                      Deny
                    </button>
                  </div>
                  <p className="hint">Did you just try to open this item? If not, deny it.</p>
                </div>
              </section>
            );
          })
        )}

        {status.log.length > 0 && (
          <section className="card">
            <span className="eyebrow">Activity on this guardian</span>
            <ul className="ledger">
              {status.log.map((l, i) => (
                <li key={`${l.requestId}-${i}`}>
                  <span className="body">
                    <strong>{l.item}</strong>
                    <span>
                      {l.device} · {new Date(l.at).toLocaleString()}
                    </span>
                  </span>
                  <span className={`badge ${l.outcome.startsWith("approved") ? "ok" : "danger"}`}>{l.outcome}</span>
                </li>
              ))}
            </ul>
          </section>
        )}
      </main>
    </div>
  );
}
