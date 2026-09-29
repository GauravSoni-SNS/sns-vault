import { type FormEvent, useState } from "react";
import { Door } from "../components/Door";
import { RecoveryKeyCard } from "../components/RecoveryKeyCard";
import { call, passphraseBytes } from "../vault/client";

// Recovering a vault with the 24-word key (Part V §3).
//
// The flow is deliberately not "enter your key, you're in". Using a recovery key
// re-keys the vault: new passphrase, new vault key, new recovery key, and every
// record re-encrypted. The reasoning is in the spec and is worth repeating on
// screen — if the recovery key was needed, it may have been needed because it
// was exposed.

const MIN_CHARS = 12;

type Step =
  | { kind: "words" }
  | { kind: "passphrase" }
  | { kind: "done"; words: string; records: number; keyGeneration: number };

export function RecoverScreen({ onFinished, onCancel }: { onFinished: () => void; onCancel: () => void }) {
  const [step, setStep] = useState<Step>({ kind: "words" });
  const [words, setWords] = useState("");
  const [pass, setPass] = useState("");
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const typedCount = words.split(/\s+/).filter(Boolean).length;

  async function checkWords(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      // Checked before the new passphrase is asked for. Finding out the key was
      // wrong *after* choosing a passphrase would be a small cruelty.
      await call("recoverCheck", { words });
      setStep({ kind: "passphrase" });
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function complete(e: FormEvent) {
    e.preventDefault();
    const chars = [...pass.normalize("NFKC")].length;
    if (chars < MIN_CHARS || pass !== confirm) return;
    setBusy(true);
    setError(null);
    const bytes = passphraseBytes(pass);
    setPass("");
    setConfirm("");
    try {
      const out = await call("recoverComplete", { words, passphrase: bytes }, [bytes.buffer]);
      setWords("");
      setStep({ kind: "done", words: out.words, records: out.records, keyGeneration: out.keyGeneration });
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setBusy(false);
    }
  }

  if (step.kind === "done") {
    return (
      <Door
        title="Vault recovered"
        tagline="Re-keyed from top to bottom. Nothing that opened it before will open it now."
        dial="open"
        dialStatus="Opened"
        showPromises={false}
      >
        <div className="stack">
          <div className="card">
            <span className="eyebrow">Done</span>
            <h2>Your vault is back</h2>
            <p>
              {step.records} item{step.records === 1 ? "" : "s"} re-encrypted under a new vault key (generation{" "}
              {step.keyGeneration}). Your old passphrase and your old recovery key no longer open this vault.
            </p>
            <p className="muted small">
              Other devices will need to sign in again and will see the new key generation the next time they sync.
            </p>
          </div>
          <RecoveryKeyCard words={step.words} title="Your new recovery key" onDone={onFinished} />
        </div>
      </Door>
    );
  }

  if (step.kind === "passphrase") {
    const chars = [...pass.normalize("NFKC")].length;
    const tooShort = chars < MIN_CHARS;
    const mismatch = confirm.length > 0 && pass !== confirm;
    return (
      <Door
        title="Recovering your vault"
        tagline="Your recovery key is correct. One more step and you are back in."
        dial={busy ? "spinning" : "idle"}
        dialStatus={busy ? "Re-keying the vault" : "Key accepted"}
        showPromises={false}
      >
        <form className="card" onSubmit={complete}>
          <span className="eyebrow">Step 2 of 2 · New passphrase</span>
          <h2>Choose a new passphrase</h2>
          <p className="muted small">
            Your recovery key is correct. Recovery always re-keys the vault: a new vault key, every item
            re-encrypted, and a new recovery key. If the old key was used, it may have been used because it was
            exposed — so nothing that opened this vault before will open it after.
          </p>
          <label>
            New master passphrase
            <input type="password" autoComplete="new-password" value={pass} onChange={(e) => setPass(e.target.value)} disabled={busy} autoFocus />
          </label>
          <p className="hint">{chars} / {MIN_CHARS}+ characters.</p>
          <label>
            Confirm
            <input type="password" autoComplete="new-password" value={confirm} onChange={(e) => setConfirm(e.target.value)} disabled={busy} />
          </label>
          {mismatch && <p className="error">The two passphrases do not match.</p>}
          {error && <p className="error">{error}</p>}
          <button type="submit" className="primary" disabled={tooShort || pass !== confirm || busy}>
            {busy ? "Re-keying the vault…" : "Recover this vault"}
          </button>
          <p className="muted small">This re-encrypts every item, so it takes a moment. Do not close the tab.</p>
        </form>
      </Door>
    );
  }

  return (
    <Door
      title="Recover your vault"
      tagline="Forgot your passphrase? Your 24-word recovery key opens the vault and re-keys it."
      dial={busy ? "spinning" : "idle"}
      dialStatus={busy ? "Checking the key" : "Recovery"}
      showPromises={false}
    >
      <form className="card" onSubmit={checkWords}>
        <span className="eyebrow">Step 1 of 2 · Recovery key</span>
        <h2>Enter your 24 words</h2>
        <p className="muted small">
          Type or paste the recovery key you saved when this vault was created. It is checked on this device; a
          mistyped key never reaches the server.
        </p>
        <label>
          Recovery key
          <textarea
            rows={5}
            autoComplete="off"
            autoCapitalize="off"
            spellCheck={false}
            value={words}
            onChange={(e) => setWords(e.target.value)}
            disabled={busy}
            placeholder="word one word two word three …"
          />
        </label>
        <p className="hint">{typedCount} / 24 words</p>
        {error && <p className="error">{error}</p>}
        <div className="row wrap">
          <button type="submit" className="primary" disabled={typedCount !== 24 || busy}>
            {busy ? "Checking…" : "Continue"}
          </button>
          <button type="button" onClick={onCancel} disabled={busy}>
            Back
          </button>
        </div>
      </form>
    </Door>
  );
}
