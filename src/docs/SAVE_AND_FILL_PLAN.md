# SNS Vault — apps, extension, and "Save this login?"

Status: **plan only — nothing here is built yet.** Written 2026-10-12.

This plan covers the desktop app, the mobile apps and the browser extension, and
the one feature that ties them together: whenever someone signs in somewhere,
SNS Vault offers to save that login — and next time, offers to fill it in.

It fits the existing ladder (`ROADMAP_AND_PHASES.md`): the desktop app is
Phase 4 (Tauri, same Rust core). The extension and mobile apps are new phases
proposed here. Nothing in this plan changes the data-class rule: real
credentials still wait for L7 and the independent review.

---

## 1. Decisions already made (by the owner, 2026-10-12)

| Question | Decision |
|---|---|
| Build now or plan first? | **Plan first**, for every platform. |
| When to ask | **Every new login**, **password changes** ("Update saved password?"), **new sign-up forms** (offer a strong password), and a **"Never for this site"** choice. |
| Vault is locked when a login happens | **Ask anyway.** On "Save", ask for face / fingerprint / main password, then save. Nothing is written until the vault is open. |

---

## 2. What the person sees

### 2.1 Signing in somewhere new

> **Save this login to SNS Vault?**
> `accounts.google.com` · riya@example.com · ••••••••
> **[Save]**  [Not now]  [Never for this site]

- The site (or app) name, the username and a masked password are shown. The
  password can be revealed with an eye button.
- **Save** → stored as a new password item, titled with the site's name.
- **Not now** → forgotten immediately.
- **Never for this site** → added to this vault's "never ask" list (§4.4).

### 2.2 Signing in with a different password for a saved site

> **Update the saved password for `github.com`?**
> riya-dev · old password → new password
> **[Update]**  [Save as a new login]  [Not now]

### 2.3 Creating a new account (sign-up form)

When a form has a "new password" field:

> **Use a strong password?** `tR7#kq…` **[Use this]**

The generated password is filled in, and once the form is sent the person is
asked to save it (§2.1). If they don't, it is still kept in a "recently
generated" list for 30 minutes, so an account is never created with a password
nobody has a copy of.

### 2.4 The vault is locked

The same question appears. Pressing **Save** asks for face, fingerprint, a phone
code or the main password (the existing "Confirm it's you" rules). If the person
walks away, or closes the question, the captured login is wiped after **2
minutes**. It is never written to disk unlocked.

### 2.5 Coming back to a saved site

A small SNS Vault button appears in the username field. One tap shows the
matching logins for this exact site; choosing one fills it in. **It never fills
by itself and never presses "Sign in"** for the person (§5).

---

## 3. Where this works — honestly

| Where | Ask to save | Fill in | How |
|---|---|---|---|
| **Browser extension** — Chrome, Edge, Brave, Firefox (Windows, macOS, Linux, ChromeOS) | **Yes** | **Yes** | Extension watches login forms on web pages |
| **Android app** | **Yes** — in apps and in browsers that support Android's autofill service | **Yes** | Android Autofill Service (the OS shows the save question for us) |
| **iPhone / iPad app** | **Partly** — only in Safari, through an SNS Vault Safari extension. Apple does not let password apps ask after logins in other apps | **Yes** — from the keyboard's password bar, in apps and Safari | AutoFill Credential Provider extension + Safari Web Extension |
| **Desktop app** — Windows, macOS, Linux | **No** for other desktop programs — the OS doesn't let a password app see logins in other programs | Websites: through the extension. Programs: copy/paste via a quick-search shortcut | Tauri app; extension connects to it |

What to tell people, in one sentence: *"On computers, add the browser extension;
on Android it works everywhere; on iPhone it fills everywhere and offers to save
in Safari."*

---

## 4. How it works

### 4.1 One core everywhere

The Rust crypto core is the only code that ever touches keys or plaintext
vault data, on every platform:

| Platform | Core runs as | UI |
|---|---|---|
| Web / extension | WebAssembly (as today) | React (reused) |
| Desktop app | Native Rust inside Tauri | React (reused) |
| Android | Native Rust library (via UniFFI → Kotlin) | Tauri mobile or native shell for the app; **Kotlin** for the Autofill Service |
| iOS | Native Rust library (via UniFFI → Swift) | Tauri mobile or native shell for the app; **Swift** for the AutoFill and Safari extensions |

Autofill on Android and iOS runs in a **separate OS-controlled process**, not
inside our app's screen, so those parts must be small native code calling the
same Rust library. No crypto is rewritten in Kotlin or Swift.

### 4.2 Every install is a device

Each extension, desktop app and phone app is a **device** in the vault's
signed list, approved the existing way (six digits match on both screens).
Removing a lost phone removes it everywhere. No new trust model is needed.

The extension can work two ways:
- **On its own** — its own encrypted copy of the vault, synced through the
  online copy (like today's web app); or
- **Connected to the desktop app** (when installed) through the browser's
  native-messaging channel, so there is one vault per computer and the desktop
  app's Windows Hello / Touch ID unlock is reused.

### 4.3 Catching a login (browser extension)

1. A content script notices a form with a password field being sent, or a
   page that sends a password and then navigates (covers modern single-page
   sites). It reads the site, username and password at that moment.
2. They go straight to the extension's background worker and are **held in
   memory only** — never written to storage — for at most 2 minutes.
3. The worker compares with the vault (if open) or simply asks (if locked):

   | Vault has… | Question |
   |---|---|
   | nothing for this site + username | Save? |
   | same site + username, different password | Update? |
   | the exact same login | (nothing) |
   | the site is on the "never" list | (nothing) |

4. The question is drawn by the **extension, not the web page**: the toolbar
   popup, or an extension-owned frame. A web page's own scripts cannot read
   it, change it, or click "Save" for the person.

### 4.4 The "never ask" list while the vault is locked

The vault's contents can't be read while it is locked, but the extension still
needs to know "don't ask here". So each device keeps a short local list of
**keyed hashes** of site names (keyed with a device secret). It answers "is this
site on the list?" without storing the site names in readable form. The real
list is also kept inside the vault, so it syncs to other devices.

### 4.5 Filling

- Matches on the **exact site**, using the registrable domain
  (`login.example.co.uk` → `example.co.uk`), never "contains".
- A saved `https` login is never offered on `http`.
- Never into a hidden field, never into a frame from a different site.
- Lookalike domains (`paypa1.com`) get a warning, not a fill.
- Showing or filling a password follows the existing "Confirm it's you" rule.
- Never presses the sign-in button.

### 4.6 Android

- An `AutofillService` answers Android's fill requests with matching logins and
  receives Android's **save requests** after a login — Android draws the "Save
  to SNS Vault?" sheet itself.
- Apps are matched by their verified package and signing certificate, plus the
  website they declare (Digital Asset Links), so a fake app can't get a real
  site's password.
- Unlock with the phone's fingerprint/face (BiometricPrompt), key held in the
  Android Keystore.

### 4.7 iOS

- An **AutoFill Credential Provider** extension puts SNS Vault logins in the
  keyboard's password bar, in apps and Safari.
- An **SNS Vault Safari Web Extension** gives the save / update / sign-up
  questions in Safari (same code as the desktop extension).
- Unlock with Face ID / Touch ID, key held in the Secure Enclave.
- In other apps, saving happens in the SNS Vault app (or its share sheet) — we
  say so plainly in the app instead of pretending.

### 4.8 Desktop app

- Tauri, as already planned in Phase 4: vault lives here, Windows Hello /
  Touch ID unlock, OS key storage, tray icon, auto-lock.
- A **quick-search shortcut** (e.g. Ctrl+Shift+Space) to find a login and copy
  it — the honest answer for desktop programs that can't be filled.
- Hosts the extension's connection (§4.2).

---

## 5. Safety rules (not negotiable)

1. Captured passwords are **never written to disk unencrypted**, and are wiped
   after 2 minutes if not saved.
2. Every question is shown by **our** code (extension popup, Android/iOS system
   sheet), never by the web page.
3. **No automatic filling and no automatic sign-in** — always a tap.
4. Exact-site matching only; https→http never; lookalike warning.
5. The extension asks only for the browser permissions it needs, and says why
   in its store listing.
6. Nothing is sent to our server except the same encrypted items as today. The
   server never learns which sites someone saves.
7. Extension and apps are built in CI from this repository, and the release is
   signed — same release rules as `RELEASE.md`.
8. Every new piece gets tests, and the save/fill flow gets a written drill
   (like AT-61/64) before it ships.

---

## 6. Order of work (proposed)

| # | Step | What it delivers | Proves it's done |
|---|---|---|---|
| 1 | **Shared "save login" logic** — ✅ done 2026-10-12 (`app/src/vault/logins.ts`, TypeScript so the extension can share it; 19 tests) | One function: given site, username, password and the vault → save / update / nothing; the "never" list; domain matching; lookalike warning | Unit tests incl. tricky domains and lookalikes |
| 2 | **Browser extension (Chrome/Edge/Brave)** — 🟡 first part built 2026-10-12 (`src/extension/`): save, update, never-list, locked-vault flow, fill-in (exact site, lookalike warning, presence rule), sign-up strong-password offer (2026-10-13, `strongPassword.ts`, 4 tests; made passwords kept 30 min), online copy inside the extension (fixed extension ID, exact-origin allow-list, its own session cookie; `server/test/extension-session.test.js`, 5 tests). Not yet run in a real Chrome | Save, update, sign-up password, fill, never-list, locked-vault flow | Drill on 10 real login pages with test accounts |
| 3 | **Firefox + Safari (macOS) versions** | Same extension, other browsers | Same drill |
| 4 | **Desktop app (Phase 4)** | Installer for Windows/macOS/Linux, quick-search, extension connection, biometric unlock | AT-23/24/45/62 + extension-connection drill |
| 5 | **Android app** | App + Autofill Service (save + fill in apps and browsers) | Drill on 10 apps + 2 browsers |
| 6 | **iOS app** | App + AutoFill provider + Safari extension | Drill on Safari + 10 apps |

Steps 1–2 give the feature to every computer user fastest. Desktop next,
because the roadmap already has it. Android before iOS because Android allows
the full feature.

Store accounts needed along the way (owner to create): Chrome Web Store, Edge
Add-ons, Firefox Add-ons, Apple Developer Program, Google Play Console.

---

## 7. Still to decide (owner)

1. **Extension on its own, or only with the desktop app?** (§4.2 — recommended: both.)
2. **App names and icons** in each store.
3. **Pricing / free tier** — stores ask at publishing time.
4. **Shared computers:** should the "Save?" question be off by default on a
   device marked as shared?
