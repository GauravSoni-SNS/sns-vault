# SNS Vault — release and incident procedure (L8)

This is the L8 procedure for the **web** build. The desktop build adds code
signing, an HSM-held release key, two-person authorization and a pinned update
channel with downgrade protection; those sections are marked *desktop* and are
not in effect yet.

Status: **written, not yet rehearsed.** The L8 exit gate requires a rehearsed
revocation drill; until one is recorded at the end of this file, L8 is not met.

---

## 1. What CI guarantees on every commit

`.github/workflows/ci.yml` runs on every push and pull request:

| Job | What it proves |
|---|---|
| Crypto core | all Rust tests pass; clippy clean on native and WebAssembly |
| Web app | the WebAssembly core builds, the app typechecks, the production bundle builds, the hygiene gate passes |
| Server | migrations apply to a fresh PostgreSQL 16; every API test passes against it, as the least-privilege role |
| Dependency audit | RustSec advisories clean; shipped npm dependencies clean at every severity; build tools clean at high and above |
| SBOM | CycloneDX bills of materials for the web app, the server and the core, kept 90 days |

Every third-party action is pinned to a commit SHA, the workflow token is
read-only, and Dependabot proposes updates as pull requests that go through all
of the above.

## 2. Release checklist (web)

1. `main` is green in CI — every job, not "mostly".
2. No open finding of severity High or Critical in the findings log.
3. The build level and data class shown in the banner are the ones the ladder
   allows. The banner is never raised in the same change that ships features.
4. Tag the release: `git tag -s vX.Y.Z` (signed tag), push the tag.
5. Download the `web-dist` and `sbom` artifacts from that tag's CI run — never
   build a release on a laptop.
6. Record the SHA-256 of `dist/index.html` and of every file in `dist/assets/`
   in the release notes, so anyone can check the bundle they were served.
7. Deploy `dist/` behind `deploy/Caddyfile` (or an equivalent host sending the
   same headers). Production API environment:
   - `NODE_ENV=production`
   - `ORIGIN=https://<domain>` (the only origin the API accepts)
   - `RP_ID=<domain>` (passkeys are bound to it; changing it later orphans every passkey)
   - database credentials for the **application** role, never the owner — it
     must not own the tables or bypass row-level security (migration 007)
   - `SNS_TOTP_KEY=<64 hex characters>` — encrypts every account's two-step
     sign-in secret. The server refuses to start in production without it.
     Generate once (`openssl rand -hex 32`), keep it in the host's secret store,
     never in the repository; losing it disables two-step sign-in for every
     account (they would need their recovery codes).
   - when the browser extension is released: `ALLOWED_ORIGINS` also lists
     `chrome-extension://<its store ID>` (exactly — never a pattern), and the
     extension is built with `SNS_EXTENSION_API_BASE=https://<domain>/api/v1`
8. Check from outside:
   - `curl -sI https://<domain>/` shows the Content-Security-Policy with
     `frame-ancestors 'none'`, `Strict-Transport-Security`, `nosniff`,
     `no-referrer`, and `Cache-Control: no-store` on `index.html`;
   - the served `index.html` and assets match the hashes from step 6;
   - the app loads, creates a vault, syncs and unlocks on a clean browser.
9. Before the **first** production release only: certificate-transparency
   monitoring is set up for the domain, and HSTS preload is submitted
   deliberately (it cannot be quickly undone).

*Desktop (not in effect):* signed installers on every platform, the release key
held in an HSM, two people approving each release, a pinned update channel that
refuses downgrades, and a published revocation list.

## 3. If something is compromised

The web build has one limit no procedure removes: **the host serves the app on
every page load**, so whoever controls the host can serve a version that
captures passphrases. Speed matters more here than anywhere else.

**Signals:** CI or a reviewer finds a malicious change; served bundle hashes do
not match the release notes; an unexpected certificate appears in CT logs; the
deploy credentials, DNS or hosting account show activity nobody made; users
report the app asking for something it never asks for.

**Within the first hour**

1. Stop serving: replace the site with a static notice (no scripts) that says
   the service is paused and not to enter a passphrase.
2. Revoke and rotate: hosting/deploy credentials, DNS registrar access, the
   database owner and application passwords, any CI secrets.
3. Preserve evidence: server logs, the audit log, the served files, CT entries.

**Within the first day**

4. Find the last known-good release by its recorded hashes; redeploy only that,
   from its CI artifact, after the credentials above are rotated.
5. Tell users plainly what happened, the window in which they could have been
   served a bad app, and what to do: anyone who **unlocked** during the window
   should change their master passphrase and rotate their vault key (Recovery &
   keys → Rotate vault key), and change the passwords of their most important
   accounts. Vault data at rest on the server stays encrypted; that is not what
   is at risk — the passphrase typed into a bad page is.
6. Log the incident in the findings log with a regression test or control that
   would have caught it.

## 4. Revocation drill log

The exit gate needs at least one entry here: a rehearsed run of section 3 on a
staging deployment, with times.

| Date | Environment | Who | Time to stop serving | Time to known-good | Notes |
|---|---|---|---|---|---|
| — | — | — | — | — | not yet rehearsed |
