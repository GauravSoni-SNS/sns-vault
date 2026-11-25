import { type FormEvent, useCallback, useEffect, useState } from "react";
import { api, ApiError } from "../vault/api";

// Team: SNS Vault for organisations (docs/ORGANIZATIONS_PLAN.md, layer 1).
// The organisation, its plan and seats, its people, invitations and the
// activity log. Names, roles and plans are not vault content, so this page
// talks to the server directly; shared vaults (layer 2) go through the vault.

type Role = "owner" | "admin" | "member";
type Plan = "basic" | "standard" | "pro";

interface OrgSummary {
  id: string;
  name: string;
  plan: Plan;
  seats: { used: number; limit: number | null };
  role: Role;
}
interface Member {
  userId: string;
  email: string | null;
  role: Role;
  status: "active" | "suspended";
  you: boolean;
}
interface Invite {
  id: string;
  email: string;
  role: Role;
  expiresAt: string;
}
interface OrgDetail extends OrgSummary {
  members: Member[];
  invites: Invite[];
}
interface AuditEvent {
  event: string;
  detail: string | null;
  actor: string | null;
  target: string | null;
  at: string;
}

const PLAN_INFO: Record<Plan, { name: string; people: string; price: string }> = {
  basic: { name: "Basic", people: "Up to 10 people", price: "Free" },
  standard: { name: "Standard", people: "Up to 50 people", price: "Paid" },
  pro: { name: "Pro", people: "Unlimited people", price: "Paid" },
};

const EVENT_TEXT: Record<string, string> = {
  "org.created": "created the organisation",
  "org.renamed": "renamed the organisation",
  "org.plan_changed": "changed the plan",
  "org.deleted": "deleted the organisation",
  "member.invited": "invited someone",
  "invite.revoked": "withdrew an invitation",
  "member.joined": "joined",
  "member.role_changed": "changed the role of",
  "member.suspended": "suspended",
  "member.reactivated": "reactivated",
  "member.removed": "removed",
  "member.left": "left",
};

const rank: Record<Role, number> = { member: 1, admin: 2, owner: 3 };
const message = (e: unknown) => (e instanceof Error ? e.message : String(e));

/**
 * The link a new member opens: always the public website, whichever app the
 * admin is using (the extension and the phone app have no address anyone else
 * can open). VITE_PUBLIC_SITE is set by their builds; the website uses itself.
 */
export function inviteLink(token: string): string {
  const site = import.meta.env.VITE_PUBLIC_SITE || `${location.origin}${location.pathname}`;
  return `${site.replace(/#.*$/, "")}#join=${encodeURIComponent(token)}`;
}

/** The token in a pasted invitation link (or a bare token). */
export function tokenFromLink(text: string): string | null {
  const m = /[#&]join=([^&\s]+)/.exec(text.trim());
  const raw = m ? decodeURIComponent(m[1]!) : text.trim();
  return /^[A-Za-z0-9_-]{20,100}$/.test(raw) ? raw : null;
}

export function OrgPanel({ joinToken: linkToken, onJoined }: { joinToken: string | null; onJoined: () => void }) {
  // From the address (#join=…) or pasted in (the extension and phone app open no links).
  const [pasted, setPasted] = useState<string | null>(null);
  const joinToken = linkToken ?? pasted;
  const [orgs, setOrgs] = useState<OrgSummary[] | null>(null);
  const [current, setCurrent] = useState<string | null>(null);
  const [detail, setDetail] = useState<OrgDetail | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadList = useCallback(async () => {
    try {
      const { orgs: list } = await api.get<{ orgs: OrgSummary[] }>("/orgs");
      setOrgs(list);
      setCurrent((c) => (c && list.some((o) => o.id === c) ? c : (list[0]?.id ?? null)));
    } catch (e) {
      setError(message(e));
      setOrgs([]);
    }
  }, []);

  const loadDetail = useCallback(async (id: string) => {
    try {
      setDetail(await api.get<OrgDetail>(`/orgs/${id}`));
    } catch (e) {
      setError(message(e));
    }
  }, []);

  useEffect(() => {
    void loadList();
  }, [loadList]);
  useEffect(() => {
    if (current) void loadDetail(current);
    else setDetail(null);
  }, [current, loadDetail]);

  const refresh = async () => {
    await loadList();
    if (current) await loadDetail(current);
  };

  if (joinToken)
    return (
      <JoinCard
        token={joinToken}
        onDone={async (orgId) => {
          setPasted(null);
          onJoined();
          await loadList();
          if (orgId) setCurrent(orgId);
        }}
      />
    );
  if (orgs === null) return <p className="muted">Loading…</p>;
  if (orgs.length === 0)
    return (
      <div className="stack">
        <CreateOrg onCreated={async (id) => { await loadList(); setCurrent(id); }} />
        <PasteInvite onToken={setPasted} />
      </div>
    );

  return (
    <div className="stack org">
      {orgs.length > 1 && (
        <label className="org-pick">
          Organisation
          <select value={current ?? ""} onChange={(e) => setCurrent(e.target.value)}>
            {orgs.map((o) => (
              <option key={o.id} value={o.id}>
                {o.name}
              </option>
            ))}
          </select>
        </label>
      )}
      {error && <p className="error">{error}</p>}
      {detail && (
        <>
          <Overview org={detail} />
          <Plans org={detail} onChanged={refresh} />
          <People org={detail} onChanged={refresh} />
          {rank[detail.role] >= rank.admin && <Invites org={detail} onChanged={refresh} />}
          <div className="card">
            <h3>Shared passwords</h3>
            <p className="muted">
              Next step: shared vaults — folders of passwords your team opens together, locked so that only the people
              you choose can read them. Not even SNS Vault, and not admins who are not in them.
            </p>
          </div>
          {rank[detail.role] >= rank.admin && <Activity orgId={detail.id} />}
          <Danger org={detail} onLeft={refresh} />
          <PasteInvite onToken={setPasted} />
        </>
      )}
    </div>
  );
}

/** "I have an invitation link": for the apps that cannot open one. */
function PasteInvite({ onToken }: { onToken: (t: string) => void }) {
  const [text, setText] = useState("");
  const [error, setError] = useState<string | null>(null);
  return (
    <form
      className="card narrow stack"
      onSubmit={(e) => {
        e.preventDefault();
        const t = tokenFromLink(text);
        if (!t) return setError("That doesn’t look like an SNS Vault invitation link.");
        setError(null);
        setText("");
        onToken(t);
      }}
    >
      <h3>Have an invitation?</h3>
      <label>
        Paste the invitation link you were sent
        <input value={text} onChange={(e) => setText(e.target.value)} placeholder="https://…#join=…" autoComplete="off" />
      </label>
      {error && <p className="error">{error}</p>}
      <button type="submit" disabled={!text.trim()}>
        Open invitation
      </button>
    </form>
  );
}

function CreateOrg({ onCreated }: { onCreated: (id: string) => void }) {
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const org = await api.post<OrgSummary>("/orgs", { name: name.trim() });
      onCreated(org.id);
    } catch (err) {
      setError(message(err));
      setBusy(false);
    }
  }
  return (
    <div className="card narrow stack">
      <h2>Use SNS Vault with your team</h2>
      <p className="muted">
        Create an organisation for your firm, invite your people, and share the passwords you all use — each person
        still has their own private vault that nobody else can open.
      </p>
      <PlanCards current={null} />
      <form className="stack" onSubmit={submit}>
        <label>
          Organisation name
          <input value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Soni & Soni Legal" minLength={2} maxLength={100} required />
        </label>
        {error && <p className="error">{error}</p>}
        <button type="submit" className="primary" disabled={busy || name.trim().length < 2}>
          {busy ? "Creating…" : "Create organisation (free)"}
        </button>
      </form>
    </div>
  );
}

function Overview({ org }: { org: OrgDetail }) {
  const { used, limit } = org.seats;
  const pct = limit ? Math.min(100, Math.round((used / limit) * 100)) : 0;
  return (
    <div className="card org-head">
      <div className="row wrap">
        <h2>{org.name}</h2>
        <span className="badge brass">{PLAN_INFO[org.plan].name}</span>
        <span className="badge">You: {org.role}</span>
      </div>
      <p className="muted">
        {limit === null ? `${used} people — no limit on Pro` : `${used} of ${limit} people (including open invitations)`}
      </p>
      {limit !== null && (
        <div className="seat-bar" role="progressbar" aria-valuemin={0} aria-valuemax={limit} aria-valuenow={used} aria-label="Seats used">
          <span style={{ width: `${pct}%` }} className={pct >= 100 ? "full" : ""} />
        </div>
      )}
    </div>
  );
}

function PlanCards({ current, onPick, busy }: { current: Plan | null; onPick?: (p: Plan) => void; busy?: boolean }) {
  return (
    <div className="plan-cards">
      {(Object.keys(PLAN_INFO) as Plan[]).map((p) => (
        <div key={p} className={`plan-card${current === p ? " current" : ""}`}>
          <strong>{PLAN_INFO[p].name}</strong>
          <span>{PLAN_INFO[p].people}</span>
          <span className="muted">{PLAN_INFO[p].price}</span>
          {onPick &&
            (current === p ? (
              <span className="badge ok">Current plan</span>
            ) : (
              <button type="button" disabled={busy} onClick={() => onPick(p)}>
                Switch to {PLAN_INFO[p].name}
              </button>
            ))}
        </div>
      ))}
    </div>
  );
}

function Plans({ org, onChanged }: { org: OrgDetail; onChanged: () => Promise<void> }) {
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<string | null>(null);
  const owner = org.role === "owner";
  async function pick(plan: Plan) {
    setBusy(true);
    setNote(null);
    try {
      await api.post(`/orgs/${org.id}/plan`, { plan });
      await onChanged();
      setNote(`Now on ${PLAN_INFO[plan].name}.`);
    } catch (e) {
      setNote(
        e instanceof ApiError && e.code === "payment_required"
          ? "Paid plans open once online payment is connected. Until then, contact SNS Vault to upgrade."
          : message(e),
      );
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="card">
      <h3>Plan</h3>
      <PlanCards current={org.plan} onPick={owner ? (p) => void pick(p) : undefined} busy={busy} />
      {!owner && <p className="muted">Only an owner can change the plan.</p>}
      {note && <p className="muted">{note}</p>}
    </div>
  );
}

function People({ org, onChanged }: { org: OrgDetail; onChanged: () => Promise<void> }) {
  const [error, setError] = useState<string | null>(null);
  const meOwner = org.role === "owner";
  const meAdmin = rank[org.role] >= rank.admin;
  async function act(fn: () => Promise<unknown>) {
    setError(null);
    try {
      await fn();
      await onChanged();
    } catch (e) {
      setError(message(e));
    }
  }
  return (
    <div className="card">
      <h3>People</h3>
      <ul className="org-people">
        {org.members.map((m) => {
          const canManage = !m.you && meAdmin && (meOwner || m.role === "member");
          return (
            <li key={m.userId} className={m.status === "suspended" ? "suspended" : ""}>
              <span className="who">
                <strong>{m.email ?? "(unknown)"}</strong>
                <small>
                  {m.role}
                  {m.status === "suspended" ? " · suspended" : ""}
                  {m.you ? " · you" : ""}
                </small>
              </span>
              {canManage && (
                <span className="row tight">
                  {meOwner && (
                    <select
                      aria-label={`Role for ${m.email}`}
                      value={m.role}
                      onChange={(e) => void act(() => api.patch(`/orgs/${org.id}/members/${m.userId}`, { role: e.target.value }))}
                    >
                      <option value="member">Member</option>
                      <option value="admin">Admin</option>
                      <option value="owner">Owner</option>
                    </select>
                  )}
                  <button
                    type="button"
                    onClick={() =>
                      void act(() =>
                        api.patch(`/orgs/${org.id}/members/${m.userId}`, { status: m.status === "active" ? "suspended" : "active" }),
                      )
                    }
                  >
                    {m.status === "active" ? "Suspend" : "Reactivate"}
                  </button>
                  <button type="button" className="danger-ghost" onClick={() => void act(() => api.del(`/orgs/${org.id}/members/${m.userId}`))}>
                    Remove
                  </button>
                </span>
              )}
            </li>
          );
        })}
      </ul>
      {error && <p className="error">{error}</p>}
    </div>
  );
}

function Invites({ org, onChanged }: { org: OrgDetail; onChanged: () => Promise<void> }) {
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<"member" | "admin">("member");
  const [link, setLink] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const full = org.seats.limit !== null && org.seats.used >= org.seats.limit;

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setLink(null);
    try {
      const r = await api.post<{ token: string; email: string }>(`/orgs/${org.id}/invites`, { email: email.trim(), role });
      setLink(inviteLink(r.token));
      setEmail("");
      await onChanged();
    } catch (err) {
      setError(message(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="card stack">
      <h3>Invite people</h3>
      {full ? (
        <p className="muted">All {org.seats.limit} seats are taken. Remove someone or move to a bigger plan to invite more.</p>
      ) : (
        <form className="row wrap" onSubmit={submit}>
          <input
            type="email"
            aria-label="Email to invite"
            placeholder="colleague@yourfirm.com"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            required
          />
          {org.role === "owner" && (
            <select aria-label="Role" value={role} onChange={(e) => setRole(e.target.value as "member" | "admin")}>
              <option value="member">Member</option>
              <option value="admin">Admin</option>
            </select>
          )}
          <button type="submit" className="primary" disabled={busy}>
            {busy ? "Inviting…" : "Invite"}
          </button>
        </form>
      )}
      {link && (
        <div className="invite-link">
          <p>
            Send this link to them (by email or chat). It works once, only for that email, for 7 days. It is shown only now.
          </p>
          <code>{link}</code>
          <button
            type="button"
            onClick={async () => {
              try {
                await navigator.clipboard.writeText(link);
                setCopied(true);
                setTimeout(() => setCopied(false), 1500);
              } catch {
                setError("Couldn't copy — select the link and copy it by hand.");
              }
            }}
          >
            {copied ? "Copied" : "Copy link"}
          </button>
        </div>
      )}
      {error && <p className="error">{error}</p>}
      {org.invites.length > 0 && (
        <>
          <h4>Waiting to join</h4>
          <ul className="org-people">
            {org.invites.map((i) => (
              <li key={i.id}>
                <span className="who">
                  <strong>{i.email}</strong>
                  <small>
                    {i.role} · until {new Date(i.expiresAt).toLocaleDateString()}
                  </small>
                </span>
                <button
                  type="button"
                  onClick={async () => {
                    try {
                      await api.del(`/orgs/${org.id}/invites/${i.id}`);
                      await onChanged();
                    } catch (e) {
                      setError(message(e));
                    }
                  }}
                >
                  Withdraw
                </button>
              </li>
            ))}
          </ul>
        </>
      )}
    </div>
  );
}

function Activity({ orgId }: { orgId: string }) {
  const [events, setEvents] = useState<AuditEvent[] | null>(null);
  useEffect(() => {
    api.get<{ events: AuditEvent[] }>(`/orgs/${orgId}/audit`).then(
      (r) => setEvents(r.events),
      () => setEvents([]),
    );
  }, [orgId]);
  return (
    <div className="card">
      <h3>Activity</h3>
      {events === null ? (
        <p className="muted">Loading…</p>
      ) : events.length === 0 ? (
        <p className="muted">Nothing yet.</p>
      ) : (
        <ul className="org-activity">
          {events.slice(0, 30).map((e, i) => (
            <li key={i}>
              <span>
                <strong>{e.actor ?? "Someone"}</strong> {EVENT_TEXT[e.event] ?? e.event}
                {e.target && e.target !== e.actor ? ` ${e.target}` : ""}
                {e.detail ? ` (${e.detail})` : ""}
              </span>
              <small className="muted">{new Date(e.at).toLocaleString()}</small>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function Danger({ org, onLeft }: { org: OrgDetail; onLeft: () => Promise<void> }) {
  const [sure, setSure] = useState<"leave" | "delete" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const me = org.members.find((m) => m.you);
  async function run(kind: "leave" | "delete") {
    setError(null);
    try {
      if (kind === "leave" && me) await api.del(`/orgs/${org.id}/members/${me.userId}`);
      if (kind === "delete") await api.del(`/orgs/${org.id}`);
      setSure(null);
      await onLeft();
    } catch (e) {
      setError(message(e));
    }
  }
  return (
    <div className="card">
      <h3>Leave or delete</h3>
      <p className="muted">Your own vault is never affected. Leaving only ends your access to this organisation.</p>
      <div className="row wrap">
        {sure === "leave" ? (
          <>
            <span>Leave {org.name}?</span>
            <button type="button" className="danger" onClick={() => void run("leave")}>
              Yes, leave
            </button>
            <button type="button" onClick={() => setSure(null)}>
              Cancel
            </button>
          </>
        ) : sure === "delete" ? (
          <>
            <span>Delete {org.name} for everyone?</span>
            <button type="button" className="danger" onClick={() => void run("delete")}>
              Yes, delete
            </button>
            <button type="button" onClick={() => setSure(null)}>
              Cancel
            </button>
          </>
        ) : (
          <>
            <button type="button" onClick={() => setSure("leave")}>
              Leave organisation
            </button>
            {org.role === "owner" && (
              <button type="button" className="danger-ghost" onClick={() => setSure("delete")}>
                Delete organisation
              </button>
            )}
          </>
        )}
      </div>
      {error && <p className="error">{error}</p>}
    </div>
  );
}

function JoinCard({ token, onDone }: { token: string; onDone: (orgId: string | null) => void }) {
  const [info, setInfo] = useState<{ orgName: string; role: Role; email: string; forYou: boolean } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    api.post<{ orgName: string; role: Role; email: string; forYou: boolean }>("/invites/preview", { token }).then(setInfo, (e) => setError(message(e)));
  }, [token]);
  async function accept() {
    setBusy(true);
    setError(null);
    try {
      const r = await api.post<{ orgId: string }>("/invites/accept", { token });
      onDone(r.orgId);
    } catch (e) {
      setError(message(e));
      setBusy(false);
    }
  }
  return (
    <div className="card narrow stack">
      <h2>Join an organisation</h2>
      {error && <p className="error">{error}</p>}
      {!info && !error && <p className="muted">Checking the invitation…</p>}
      {info && (
        <>
          <p>
            <strong>{info.orgName}</strong> invited <strong>{info.email}</strong> to join as {info.role === "admin" ? "an admin" : "a member"}.
          </p>
          {info.forYou ? (
            <p className="muted">Your own vault stays private. You'll see the passwords your team shares with you.</p>
          ) : (
            <p className="error">This invitation is for {info.email}. Sign out and sign in with that email to accept it.</p>
          )}
          <div className="row">
            <button type="button" className="primary" disabled={!info.forYou || busy} onClick={() => void accept()}>
              {busy ? "Joining…" : "Join"}
            </button>
            <button type="button" onClick={() => onDone(null)}>
              Not now
            </button>
          </div>
        </>
      )}
    </div>
  );
}
