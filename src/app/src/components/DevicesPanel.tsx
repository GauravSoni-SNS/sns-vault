import { useCallback, useEffect, useState } from "react";
import { call } from "../vault/client";
import { PRESENCE_REQUIRED, type RosterRow } from "../vault/protocol";
import { Icon } from "./Icon";
import { PresencePrompt } from "./PresencePrompt";

// Devices (Part III §4).
//
// Each browser holding this vault has its own key. A new one joins *pending*:
// it can read the vault — it has the passphrase — but guardians will not answer
// it until an approved device has compared six digits with it and signed it in.
// The digits exist because the server relays the keys, and a server that
// swapped one would change the digits on one screen and not the other.

type Standing = RosterRow["standing"] | "unknown";

export function Sas({ digits }: { digits: string }) {
  return (
    <div className="sas" aria-label={`Six digits: ${digits.split("").join(" ")}`}>
      {digits.split("").map((d, i) => (
        <span key={i}>{d}</span>
      ))}
    </div>
  );
}

export function shortFingerprint(fp: string): string {
  return fp
    .slice(0, 16)
    .toUpperCase()
    .replace(/(.{4})/g, "$1 ")
    .trim();
}

const STANDING_LABEL: Record<Standing, string> = {
  approved: "Approved",
  pending: "Waiting for approval",
  revoked: "Revoked",
  untrusted: "Not trusted",
  absent: "Not added yet",
  unknown: "Turn on the online copy to check",
};

export function DevicesPanel() {
  const [state, setState] = useState<{
    me: { signPub: string; fingerprint: string; name: string };
    standing: Standing;
    roster: RosterRow[];
    signedIn: boolean;
  } | null>(null);
  const [requests, setRequests] = useState<Array<{ id: string; platform: string; createdAt: string; status: string; fingerprint: string }>>([]);
  const [error, setError] = useState<string | null>(null);
  const [joinSas, setJoinSas] = useState<string | null>(null);
  const [joining, setJoining] = useState(false);
  const [approval, setApproval] = useState<{ id: string; sas: string } | null>(null);
  const [name, setName] = useState("");
  const [editingName, setEditingName] = useState(false);
  const [busy, setBusy] = useState(false);
  const [retry, setRetry] = useState<(() => Promise<void>) | null>(null);
  const [confirmRevoke, setConfirmRevoke] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    try {
      const s = await call("deviceState", undefined);
      setState(s);
      setName((n) => n || s.me.name);
      if (s.signedIn && s.standing === "approved") setRequests(await call("enrolments", undefined));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  useEffect(() => {
    void refresh();
    const t = setInterval(refresh, 4000);
    return () => clearInterval(t);
  }, [refresh]);

  // The joining side polls for the approver's keys, then shows the digits.
  useEffect(() => {
    if (!joining) return;
    const t = setInterval(async () => {
      try {
        const r = await call("enrolPoll", undefined);
        if (r.sas) setJoinSas(r.sas);
        if (r.status === "approved") {
          setJoining(false);
          setJoinSas(null);
          void refresh();
        }
        if (r.status === "rejected") {
          setJoining(false);
          setJoinSas(null);
          setError("The other device rejected this one. If you did not do that, someone may be trying to join your vault.");
        }
      } catch {
        /* keep polling */
      }
    }, 2000);
    return () => clearInterval(t);
  }, [joining, refresh]);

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

  if (!state) return <div className="muted">Loading devices…</div>;

  const others = state.roster.filter((r) => r.role === 1 && r.pubkey !== state.me.signPub);

  return (
    <div className="stack" style={{ maxWidth: 640 }}>
      <div className="page-head">
        <span className="eyebrow">Protection</span>
        <h1>Devices</h1>
        <p>Every browser that holds this vault, and whether it has been approved by one you already trust.</p>
      </div>

      {error && <p className="error">{error}</p>}
      {retry && (
        <PresencePrompt
          passphraseOnly
          reason="Approving a device lets it into your vault for good. Enter your main password first, so an unlocked screen left unattended is not enough."
          onConfirmed={() => {
            const fn = retry;
            setRetry(null);
            void run(fn);
          }}
          onCancel={() => setRetry(null)}
        />
      )}

      <section className="card">
        <span className="eyebrow">This device</span>
        <div className="device-me">
          <div className="icon-tile">
            <Icon name="devices" />
          </div>
          <div className="body">
            {editingName ? (
              <div className="input-row">
                <input value={name} onChange={(e) => setName(e.target.value)} maxLength={60} aria-label="Device name" autoFocus />
                <button
                  type="button"
                  className="primary"
                  onClick={() =>
                    run(async () => {
                      await call("setDeviceName", { name });
                      setEditingName(false);
                      await refresh();
                    })
                  }
                >
                  Save
                </button>
              </div>
            ) : (
              <h3 style={{ margin: 0 }}>
                {state.me.name}{" "}
                <button type="button" className="link" onClick={() => setEditingName(true)}>
                  rename
                </button>
              </h3>
            )}
            <span className="mono small muted">{shortFingerprint(state.me.fingerprint)}</span>
          </div>
          <span className={`badge ${state.standing === "approved" ? "ok" : state.standing === "pending" ? "brass" : "danger"}`}>
            {STANDING_LABEL[state.standing]}
          </span>
        </div>

        {state.standing === "pending" && (
          <div className="callout">
            <p>
              <strong>This device is not approved yet.</strong> It can open your vault, but your guardians will not
              answer it until another of your devices approves it.
            </p>
            {!state.signedIn ? (
              <p className="small muted">Turn on the online copy first (Safety → Online copy) — approval goes through it.</p>
            ) : !joining ? (
              <button type="button" className="primary" disabled={busy} onClick={() => run(async () => { await call("enrolStart", undefined); setJoining(true); })}>
                Ask another device to approve this one
              </button>
            ) : joinSas ? (
              <>
                <p>On your other device, check that it shows exactly these six digits, then approve there:</p>
                <Sas digits={joinSas} />
                <p className="small muted">If the digits differ, reject on the other device. Someone is in the middle.</p>
              </>
            ) : (
              <p className="small">
                Waiting… On a device you already use, open <strong>Devices</strong> — this request will be there.
              </p>
            )}
          </div>
        )}
        {state.standing === "unknown" && (
          <p className="hint">Turn on the online copy to see which devices can open this vault.</p>
        )}
      </section>

      {approval && (
        <section className="request">
          <div className="request-head">Approve a new device?</div>
          <div className="request-body">
            <p>Compare with the screen of the device that is joining. The six digits must be identical.</p>
            <Sas digits={approval.sas} />
            <div className="row wrap">
              <button
                type="button"
                className="primary big"
                disabled={busy}
                onClick={() =>
                  run(async () => {
                    await call("enrolApprove", { id: approval.id });
                    setApproval(null);
                    await refresh();
                  })
                }
              >
                <Icon name="check" /> They match — approve
              </button>
              <button
                type="button"
                className="danger-ghost"
                disabled={busy}
                onClick={() =>
                  run(async () => {
                    await call("enrolReject", { id: approval.id });
                    setApproval(null);
                    await refresh();
                  })
                }
              >
                They don't match — reject
              </button>
            </div>
          </div>
        </section>
      )}

      {state.standing === "approved" && requests.length > 0 && !approval && (
        <section className="card">
          <span className="eyebrow">Waiting for you</span>
          <h2>A device wants to join</h2>
          <ul className="ledger">
            {requests.map((r) => (
              <li key={r.id}>
                <span className="icon">
                  <Icon name="devices" />
                </span>
                <span className="body">
                  <strong>New {r.platform} device</strong>
                  <span className="mono">{shortFingerprint(r.fingerprint)}</span>
                  <span> · asked {new Date(r.createdAt).toLocaleTimeString()}</span>
                </span>
                <button
                  type="button"
                  className="primary"
                  disabled={busy}
                  onClick={() => run(async () => setApproval({ id: r.id, ...(await call("enrolClaim", { id: r.id })) }))}
                >
                  Review
                </button>
              </li>
            ))}
          </ul>
          <p className="hint">Only approve a device you are setting up yourself, right now.</p>
        </section>
      )}

      <section className="card">
        <span className="eyebrow">Devices that can open this vault</span>
        <h2>Other devices</h2>
        {others.length === 0 ? (
          <p className="muted">
            None yet. Open this vault in another browser, sign in, and approve it here. A second device also lets each
            one check the server is showing them the same history.
          </p>
        ) : (
          <ul className="ledger">
            {others.map((d) => (
              <li key={d.pubkey}>
                <span className="icon">
                  <Icon name="devices" />
                </span>
                <span className="body">
                  <strong>{d.name || `${d.platform} device`}</strong>
                  <span className="mono">{shortFingerprint(d.fingerprint)}</span>
                </span>
                <span className={`badge ${d.standing === "approved" ? "ok" : d.standing === "pending" ? "brass" : "danger"}`}>
                  {STANDING_LABEL[d.standing]}
                </span>
                {d.standing !== "revoked" &&
                  (confirmRevoke === d.pubkey ? (
                    // A revocation is permanent: it is signed into the roster and
                    // never undone by a sync. One more click, with that said.
                    <span className="row wrap" role="group" aria-label="Confirm revoke">
                      <span className="small muted">Permanent. Revoke?</span>
                      <button
                        type="button"
                        className="danger"
                        disabled={busy}
                        onClick={() =>
                          run(async () => {
                            await call("revokeDevice", { pubkey: d.pubkey, guardian: false });
                            setConfirmRevoke(null);
                            await refresh();
                          })
                        }
                      >
                        Yes, revoke
                      </button>
                      <button type="button" disabled={busy} onClick={() => setConfirmRevoke(null)}>
                        Cancel
                      </button>
                    </span>
                  ) : (
                    <button type="button" className="danger-ghost" disabled={busy} onClick={() => setConfirmRevoke(d.pubkey)}>
                      Revoke
                    </button>
                  ))}
              </li>
            ))}
          </ul>
        )}
        <p className="hint">
          Removing a device stops it opening your vault from now on. It can't un-see anything it has
          already seen — for that, also use Safety → Backup words → Change all the locks.
        </p>
      </section>
    </div>
  );
}
