// The combination dial.
//
// Argon2id at 256 MiB takes a noticeable second or two, and it is the one moment
// every user waits through every day. Rather than a spinner, the dial turns —
// left, right, left, the way a real combination is entered — while the key is
// derived, and settles open when it is done. It is decoration, but honest
// decoration: it moves exactly while real work is happening and stops when it
// stops. Reduced-motion users get a still dial and a text status instead.

type DialState = "idle" | "spinning" | "open";

export function VaultDial({ state, status }: { state: DialState; status?: string }) {
  const ticks = Array.from({ length: 60 }, (_, i) => i);
  return (
    <>
      <svg className={`dial ${state}`} viewBox="0 0 200 200" role="img" aria-label="Vault dial">
        <defs>
          <radialGradient id="dial-metal" cx="38%" cy="32%" r="75%">
            <stop offset="0" stopColor="#f3dfa8" />
            <stop offset="0.45" stopColor="#c9a052" />
            <stop offset="1" stopColor="#7c5a1c" />
          </radialGradient>
          <radialGradient id="dial-hub" cx="40%" cy="35%" r="70%">
            <stop offset="0" stopColor="#2b4a40" />
            <stop offset="1" stopColor="#0e1d18" />
          </radialGradient>
        </defs>

        {/* Outer bezel — fixed. The index mark at the top is what the dial is
            read against. */}
        <circle cx="100" cy="100" r="96" fill="#0f201a" stroke="currentColor" strokeOpacity="0.35" strokeWidth="1.5" />
        <circle cx="100" cy="100" r="88" fill="none" stroke="currentColor" strokeOpacity="0.18" strokeWidth="1" />
        <path d="M100 2 L106 14 L94 14 Z" fill="currentColor" />

        {/* The turning face. */}
        <g className="dial-face">
          <circle cx="100" cy="100" r="82" fill="url(#dial-metal)" />
          <circle cx="100" cy="100" r="82" fill="none" stroke="#5c4212" strokeOpacity="0.55" strokeWidth="1.2" />
          {ticks.map((i) => {
            const long = i % 5 === 0;
            const a = (i * 6 * Math.PI) / 180;
            const r1 = 80;
            const r2 = long ? 68 : 74;
            return (
              <line
                key={i}
                x1={100 + r1 * Math.sin(a)}
                y1={100 - r1 * Math.cos(a)}
                x2={100 + r2 * Math.sin(a)}
                y2={100 - r2 * Math.cos(a)}
                stroke="#3a2a0b"
                strokeOpacity={long ? 0.85 : 0.5}
                strokeWidth={long ? 1.8 : 1}
              />
            );
          })}
          {[0, 10, 20, 30, 40, 50].map((n) => {
            const a = (n * 6 * Math.PI) / 180;
            return (
              <text
                key={n}
                x={100 + 57 * Math.sin(a)}
                y={100 - 57 * Math.cos(a) + 4}
                textAnchor="middle"
                fontSize="11"
                fontFamily="Palatino Linotype, Palatino, Georgia, serif"
                fill="#3a2a0b"
                fontWeight="600"
              >
                {n}
              </text>
            );
          })}
          <circle cx="100" cy="100" r="36" fill="url(#dial-hub)" stroke="#5c4212" strokeWidth="1.5" />
          {/* The knurled grip. */}
          <rect x="94" y="68" width="12" height="26" rx="6" fill="url(#dial-metal)" stroke="#5c4212" strokeWidth="1" />
          <circle cx="100" cy="100" r="5" fill="url(#dial-metal)" />
        </g>
      </svg>
      <div className="dial-status" aria-live="polite">
        {status ?? ""}
      </div>
    </>
  );
}
