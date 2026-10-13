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
7. **Sign-up:** open http://127.0.0.1:5190/signup.html and click "Choose a
   password". SNS Vault offers a strong password; **Use it** fills both
   password boxes. After **Create account**, it asks to save the login. A made
   password you never save stays in the toolbar popup for 30 minutes, with
   **Save to vault**.

## Online copy (same vault as the website)

The extension's vault talks to the SNS Vault server directly, with a sign-in
cookie of its own (signing out of the website does not sign out the extension,
and the reverse).

- The extension has a **fixed ID**, `ooemlihfpiaagakieododcpeailcfhpj`, from the
  public `key` in `manifest.json`. The server accepts it only because
  `ALLOWED_ORIGINS` lists `chrome-extension://ooemlihfpiaagakieododcpeailcfhpj`
  (already set for the local `sns-vault-api` server). Any other extension is refused.
- Server address: `http://127.0.0.1:8787/v1` in development. For a release, build with
  `SNS_EXTENSION_API_BASE=https://<domain>/api/v1` and add the extension origin to
  the production `ALLOWED_ORIGINS`.
- To get the same passwords as the website: in the extension's vault choose
  **Open my vault on this device (sign in)** with the same name and main password.

## The vault stays open while the browser is open

In the extension the vault runs in a shared background worker, kept alive by a
hidden page (`app/keepalive.html`, opened with `chrome.offscreen`). Refreshing or
closing the vault tab does not lock it; it locks when the browser closes, when
the auto-lock time passes (default 4 hours, "Never" can be chosen), or when the
Lock button is pressed. That hidden page also answers save/fill questions, so
they work with no vault tab open. The website keeps its stricter behaviour:
refreshing it locks the vault.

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

- **Face / fingerprint** inside the extension — main password and phone code work.
- Firefox and Safari versions; connection to the desktop app.
