# Security policy

SNS Vault is a **pre-release** password and document vault. Its build level is
shown in a banner inside the app; until that banner allows it, the vault must
hold **test data only**. Real credentials wait for an independent
cryptographic review (see `src/docs/ROADMAP_AND_PHASES.md`, rule 7).

## Reporting a vulnerability

Please report privately through GitHub: open the repository's **Security** tab
and choose **Report a vulnerability**. Do not open a public issue for anything
that could put someone's vault at risk.

Useful to include: what an attacker controls (the server, the network, another
device, a browser extension, physical access), the steps, and what they gain.

You will get an acknowledgement, and findings are logged — with credit if you
want it — in the findings log in `src/docs/ROADMAP_AND_PHASES.md`. A finding is
closed only when a regression test for it exists.

## What is in scope

- The cryptographic core (`src/core`) — key derivation, encryption, the signed
  manifest, guarded items, device keys, recovery and backups.
- The web client (`src/app`) — anything that lets a script, extension, frame or
  server read vault contents or act without the person's consent.
- The API (`src/server`) — anything that lets one account reach another's data,
  forge approvals, or bypass rate limits and audit logging.

## What the design already assumes

The threat model is written down in `SNS_VAULT_MASTER_SPECIFICATION.md`. In
short: the server is assumed to be able to lie, withhold and roll back, and the
client is built to notice. A report that the server *can refuse service* is
expected behaviour; a report that it can make the client *accept* something
false is exactly what we want to hear about.

## Supported versions

Only the latest commit on `main` is supported while the project is pre-release.
