# SNS Vault for organisations — plan

One product, many organisations. A firm signs up, invites its people and shares
passwords with them — on the same servers and the same apps as personal users.
No organisation gets its own copy of the system.

Owner decision (2026-11-25): three plans, priced per organisation.

| Plan | People | Price |
|---|---|---|
| Basic | up to 10 | free |
| Standard | up to 50 | paid (amount: owner to set) |
| Pro | unlimited | paid (amount: owner to set) |

"People" counts active members plus invitations not yet accepted or withdrawn.
A suspended member still holds a seat until removed.

## What stays true

- **Zero knowledge, shared or not.** The server stores only locked data. A shared
  item is locked under its shared vault's key; that key is locked separately for
  each member allowed in. Admins manage *who* may open a shared vault, never by
  reading it: an admin who is not a member of a shared vault cannot open it.
- **Personal vaults stay personal.** Joining an organisation gives it no access to
  anyone's own vault. Leaving takes nothing of yours with it.
- **One account everywhere.** The same email and main password open the personal
  vault and every organisation the person belongs to, on the website, the
  extension and the phone.

## Layers (each shipped and tested before the next)

### 1. Organisations, people, plans — server

- `organizations` (name, plan), `org_members` (owner / admin / member;
  active / suspended), `org_invites` (email, role, one-time link, 7-day expiry),
  `org_audit` (append-only, fixed list of events).
- Roles:
  - **Owner** — everything, including plan, deleting the organisation and
    naming admins. At least one owner always remains.
  - **Admin** — invites, removes and suspends members; manages shared-vault
    access; reads the activity log.
  - **Member** — uses the shared vaults they are given.
- Seat limits enforced on invite *and* on accept (the plan may have changed in
  between). Downgrading is refused while more people hold seats than the new
  plan allows.
- Invites are links an admin hands over (email delivery comes with hosting). The
  invite is for one email; only an account with that email can accept it.
- Paid plans: a plan can be switched only through billing (layer 4). Until a
  payment provider is connected, a development switch (`SNS_BILLING=off`) lets
  the owner change plans directly; production refuses with "payment required".
- Row-level security: a database account sees only organisations it belongs to.

### 2. Shared vaults — encryption core

- Each person gets a **sharing key** (X25519), derived inside the core from their
  vault key, so every device that opens the vault has it and nothing new needs
  backing up. Its public half is published to the server.
- A **shared vault** has a random 256-bit key. Granting access seals that key to
  the member's sharing public key (`sealbox`, context bound to the shared vault
  id and key generation). Items are sealed under the shared vault key with AAD
  binding the shared vault id, item id and revision — the same item format as
  the personal vault.
- Removing someone: the shared vault key is rotated and re-sealed to the
  remaining members; items are re-sealed under the new key. The person removed
  keeps nothing they had not already copied — the activity log lists what they
  could open, so the admin can change those passwords.
- Shared vault names are locked too (the server sees ids, not "Bank accounts").
- Known limit to state plainly: the server hands out members' public keys. A
  malicious server could substitute one at the moment access is granted. The
  defence is key fingerprints shown to both people (layer 3), as other
  end-to-end products do.

### 3. Screens — website, extension, phone

- **Organisation** in the menu: plan and seats, members (invite, role, suspend,
  remove), pending invites, shared vaults (create, who has access), activity log.
- Shared items appear in Passwords under their shared vault's name, and the
  extension and phone fill them like your own.
- Accepting an invite: open the link → sign in or create an account with that
  email → join.

### 4. Billing

- Razorpay (India) and/or Stripe: plan upgrades, monthly/yearly, invoices,
  failed-payment grace period, then read-only (never locked out of data).
- Needs the owner's merchant account and prices.

### 5. Enterprise (later)

Company sign-in (Google Workspace / Microsoft 365 SSO), automatic joining and
leaving (SCIM), firm-wide rules (require two-step sign-in, maximum auto-lock,
no exports), admin-assisted account recovery that still cannot read personal
vaults, SOC 2 / ISO 27001.
