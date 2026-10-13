import { Icon, type IconName } from "./Icon";
import { StaySafeChecklist } from "./StaySafe";

// The Safety page: one plain list instead of a row of tabs.
//
// Each line says, in everyday words, what the thing is for — so someone who has
// never used a password manager can pick the one they need without knowing
// words like "recovery key", "sync" or "guardian" first. The rarely needed
// options sit under "Advanced", closed by default.

export type SafetyPlace = "keys" | "sync" | "backup" | "health" | "confirm" | "settings" | "devices" | "guardians";

type Entry = { id: SafetyPlace; icon: IconName; title: string; text: string };

const ESSENTIALS: readonly Entry[] = [
  {
    id: "keys",
    icon: "lifebuoy",
    title: "Backup words",
    text: "Your 24 words — the only way back in if you forget your main password.",
  },
  {
    id: "sync",
    icon: "sync",
    title: "Online copy",
    text: "Keep a locked copy online, so nothing is lost if this device breaks. Needed to use other devices.",
  },
  {
    id: "backup",
    icon: "archive",
    title: "Backup file",
    text: "Save everything to one locked file you keep yourself — on a USB stick, for example.",
  },
];

const EXTRA: readonly Entry[] = [
  {
    id: "health",
    icon: "check",
    title: "Password check",
    text: "Find weak passwords, and ones you use on more than one site — then fix them in one tap.",
  },
  {
    id: "confirm",
    icon: "face",
    title: "Phone code or face",
    text: "Show a password with your face, fingerprint or a code from your phone, instead of typing your main password.",
  },
  {
    id: "settings",
    icon: "lock",
    title: "Auto-lock",
    text: "Choose how soon the vault locks itself when you stop using it.",
  },
];

const ADVANCED: readonly Entry[] = [
  {
    id: "devices",
    icon: "devices",
    title: "Your devices",
    text: "See which phones and computers can open this vault, add one, or remove a lost one.",
  },
  {
    id: "guardians",
    icon: "guardian",
    title: "Second-device approval",
    text: "For your most important passwords: another device of yours must say yes before they open.",
  },
];

export const SAFETY_TITLES: Record<SafetyPlace, string> = Object.fromEntries(
  [...ESSENTIALS, ...EXTRA, ...ADVANCED].map((e) => [e.id, e.title]),
) as Record<SafetyPlace, string>;

export function SafetyPanel({ onOpen, attention }: { onOpen: (place: SafetyPlace) => void; attention: number }) {
  const row = (e: Entry) => (
    <li key={e.id}>
      <button type="button" className="safety-row" onClick={() => onOpen(e.id)}>
        <span className="safety-icon" aria-hidden>
          <Icon name={e.icon} />
        </span>
        <span className="safety-text">
          <strong>{e.title}</strong>
          <span>{e.text}</span>
        </span>
        {e.id === "guardians" && attention > 0 && <span className="dot" aria-label="Needs your attention" />}
        <span className="safety-go" aria-hidden>
          ›
        </span>
      </button>
    </li>
  );

  return (
    <div className="safety">
      <div className="page-head">
        <span className="eyebrow">Safety</span>
        <h1>Safety</h1>
        <p className="muted">Three steps so you never lose anything, then a few extras.</p>
      </div>

      <h2 className="safety-group">3 steps so you never lose anything</h2>
      <StaySafeChecklist onOpen={(place) => onOpen(place)} />

      <h2 className="safety-group">Extra protection</h2>
      <ul className="safety-list">{EXTRA.map(row)}</ul>

      <details className="safety-advanced" open={attention > 0}>
        <summary>Advanced</summary>
        <ul className="safety-list">{ADVANCED.map(row)}</ul>
      </details>
    </div>
  );
}
