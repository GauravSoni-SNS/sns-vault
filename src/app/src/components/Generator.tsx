import { useCallback, useEffect, useState } from "react";
import { call } from "../vault/client";
import type { GenOptions } from "../vault/protocol";

// Generation happens in the Rust core (rejection sampling over the OS CSPRNG).
// Math.random() is never involved.

export function Generator({ onUse }: { onUse: (password: string) => void }) {
  const [opts, setOpts] = useState<GenOptions>({
    length: 24,
    lowercase: true,
    uppercase: true,
    digits: true,
    symbols: true,
  });
  const [value, setValue] = useState("");
  const [bits, setBits] = useState(0);
  const [error, setError] = useState<string | null>(null);

  const regenerate = useCallback(async (o: GenOptions) => {
    try {
      const r = await call("generate", { options: o });
      setValue(r.password);
      setBits(r.bits);
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  useEffect(() => {
    void regenerate(opts);
  }, [opts, regenerate]);

  const toggle = (k: "lowercase" | "uppercase" | "digits" | "symbols") => setOpts((o) => ({ ...o, [k]: !o[k] }));

  return (
    <div className="generator">
      <div className="gen-output mono">{value || "—"}</div>
      <div className="gen-controls">
        <label className="slider">
          Length {opts.length}
          <input
            type="range"
            min={8}
            max={128}
            value={opts.length}
            onChange={(e) => setOpts((o) => ({ ...o, length: Number(e.target.value) }))}
          />
        </label>
        <div className="row wrap">
          {(["lowercase", "uppercase", "digits", "symbols"] as const).map((k) => (
            <label key={k} className="check inline">
              <input type="checkbox" checked={opts[k]} onChange={() => toggle(k)} />
              {k === "lowercase" ? "a–z" : k === "uppercase" ? "A–Z" : k === "digits" ? "0–9" : "!#$"}
            </label>
          ))}
        </div>
        <div className="muted small">{error ?? `${strengthWord(bits)} · ≈ ${Math.floor(bits)} bits`}</div>
      </div>
      <div className="row">
        <button type="button" onClick={() => regenerate(opts)}>
          Regenerate
        </button>
        <button type="button" className="primary" disabled={!value || !!error} onClick={() => onUse(value)}>
          Use this password
        </button>
      </div>
    </div>
  );
}

/** Plain words for a generated password's strength. Bits are for the curious; this is for everyone. */
function strengthWord(bits: number): string {
  if (bits >= 100) return "Very strong — not guessable";
  if (bits >= 72) return "Strong";
  if (bits >= 50) return "Fair — make it longer";
  return "Weak — make it longer";
}
