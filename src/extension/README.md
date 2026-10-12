# SNS Vault browser extension

Asks **"Save this login?"** when you sign in on a website, and keeps the login
in your SNS Vault. Plan and safety rules: `../docs/SAVE_AND_FILL_PLAN.md`.

Status: **first working version — test data only** (same trial rules as the app).

## Try it (Chrome, Edge or Brave)

1. Build it (from `src/app`):
   ```
   npm run build:extension
   ```
2. Open `chrome://extensions` (Edge: `edge://extensions`), turn on
   **Developer mode**, press **Load unpacked**, and choose `src/extension/dist`.
3. Click the SNS Vault icon in the toolbar → **Open my vault**. This is a new,
   empty vault for the extension: create one (test password), or bring an
   existing one in with **Bring my vault back from a backup file**.
4. Open the practice page (start `sns-extension-practice` from the launch
   list) at http://127.0.0.1:5190, sign in with made-up details →
   the question appears top-right. Try **Save**, sign in again with another
   password (→ **Update**), and **Never for this site**.
5. Lock the vault and sign in on the practice page again: press **Save** —
   the vault opens; after you unlock it, the login is saved.
6. **Fill in:** open the practice page again and click the Email or Password
   box. A list of your saved logins for that site appears under it; pick one
   and both boxes are filled (it never presses Sign in for you). With the
   vault locked, the list offers to open it.

## How it fits together

| File | Runs in | Job |
|---|---|---|
| `content.ts` | every web page (isolated) | notices a login being sent; shows the question frame |
| `background.ts` | extension service worker | holds a caught login ≤ 2 min in memory, asks the vault, relays answers, "never" list |
| `prompt.*` | extension frame on the page | the question itself — the page can't read or press it |
| `fill.*` | extension frame under a login field | saved logins for this exact site; a choice here fills the fields |
| `popup.*` | toolbar button | "Open my vault" |
| `../app` (built into `dist/vault/`) | extension tab | the vault: keys, items, the WebAssembly core |

## Not done yet

- The strong-password offer on sign-up forms (next step).
- **Online copy inside the extension** — the extension's vault is on its own for now
  (use a backup file to bring your vault in). Connecting it to your account comes next.
- **Face / fingerprint** inside the extension — main password and phone code work.
- Firefox and Safari versions; connection to the desktop app.
