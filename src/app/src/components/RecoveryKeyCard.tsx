import { useMemo, useState } from "react";

// Showing a recovery key (Part V §2, "Presentation").
//
// Three rules this screen exists to keep, none of which are about looking nice:
//
//   1. **Once.** The app cannot show these words again, because it does not keep
//      them. That is said on the screen, not just in the docs — someone who
//      thinks they can come back for it later has not written it down.
//   2. **Verified.** Three randomly-chosen words must be typed back before the
//      screen can be dismissed. An unverified recovery key is statistically an
//      absent one; the friction is the entire point.
//   3. **Not silently copyable.** Copying to the clipboard is an explicit,
//      separate action with its own warning, never the default.

const VERIFY_COUNT = 3;

export function RecoveryKeyCard({
  words,
  title = "Your recovery key",
  onDone,
}: {
  words: string;
  title?: string;
  onDone: () => void;
}) {
  const list = useMemo(() => words.split(/\s+/).filter(Boolean), [words]);

  // Chosen once, from the CSPRNG rather than Math.random. Not because guessing
  // the indices would break anything, but because there is a correct source for
  // randomness in a security product and it costs nothing to use it.
  const asked = useMemo(() => {
    const picks = new Set<number>();
    const buf = new Uint32Array(16);
    crypto.getRandomValues(buf);
    let i = 0;
    while (picks.size < VERIFY_COUNT && i < buf.length) {
      picks.add((buf[i++] ?? 0) % list.length);
    }
    return [...picks].sort((a, b) => a - b);
  }, [list.length]);

  const [typed, setTyped] = useState<Record<number, string>>({});
  const [revealed, setRevealed] = useState(true);
  const [copied, setCopied] = useState(false);
  const [confirming, setConfirming] = useState(false);

  const correct = asked.every((i) => typed[i]?.trim().toLowerCase() === list[i]);

  if (confirming) {
    return (
      <div className="card narrow">
        <h1>Check your recovery key</h1>
        <p className="muted small">
          These words are the only way back into this vault if you forget your passphrase. They are shown once.
        </p>
        {asked.map((i) => (
          <label key={i}>
            Word {i + 1}
            <input
              autoComplete="off"
              autoCapitalize="off"
              spellCheck={false}
              value={typed[i] ?? ""}
              onChange={(e) => setTyped((t) => ({ ...t, [i]: e.target.value }))}
            />
          </label>
        ))}
        {Object.keys(typed).length > 0 && !correct && (
          <p className="hint warn">That does not match. Check the words you wrote down.</p>
        )}
        <div className="row wrap">
          <button type="button" className="primary" disabled={!correct} onClick={onDone}>
            Done — I have stored it safely
          </button>
          <button type="button" onClick={() => setConfirming(false)}>
            Show the words again
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="card narrow">
      <h1>{title}</h1>
      <p>
        Write these 24 words down and keep them somewhere physically safe. Treat them exactly as you would your
        master passphrase: anyone holding them can open this vault.
      </p>
      <p className="hint warn">
        <strong>This is the only time they will be shown.</strong> The app does not store them and cannot show them
        to you again — a vault that kept its own recovery key would not have one.
      </p>

      {revealed ? (
        <ol className="recovery-words">
          {list.map((w, i) => (
            <li key={`${i}-${w}`}>
              <span className="num">{i + 1}</span>
              {w}
            </li>
          ))}
        </ol>
      ) : (
        <button type="button" onClick={() => setRevealed(true)}>
          Show the words
        </button>
      )}

      <div className="row wrap">
        <button type="button" className="primary" onClick={() => setConfirming(true)}>
          I have written it down
        </button>
        <button type="button" onClick={() => setRevealed(false)}>
          Hide
        </button>
        <button
          type="button"
          onClick={async () => {
            // Deliberate, separate, and warned about. The clipboard is readable
            // by other software and survives until something replaces it.
            await navigator.clipboard.writeText(words);
            setCopied(true);
          }}
        >
          Copy to clipboard
        </button>
      </div>
      {copied && (
        <p className="hint warn">
          Copied. The clipboard is not a safe place for this — paste it into an offline password manager or a piece
          of paper now, then copy something else.
        </p>
      )}
    </div>
  );
}
