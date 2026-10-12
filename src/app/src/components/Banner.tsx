// The data-class banner (ROADMAP_AND_PHASES.md §1, "Data authorization").
// Its content comes from constants compiled into the Rust core, and it has no
// close button: below L7 it must not be dismissable.
//
// It speaks to the person using the app, not to the team building it: what
// they may and may not store, in everyday words. The build level stays in the
// tooltip for testers.

const LIMITS: Record<string, { title: string; text: string }> = {
  SYNTHETIC: { title: "Test version", text: "Use made-up passwords only — nothing real yet." },
  THROWAWAY: { title: "Test version", text: "Only use test accounts you don't care about." },
  LOW: { title: "Trial version", text: "Don't save bank, card or work passwords here yet." },
  REAL: { title: "Early version", text: "Real passwords are fine. Please don't add work documents yet." },
  SENSITIVE: { title: "Early version", text: "Everything can be stored." },
};

export function Banner({ level, dataClass }: { level: number; dataClass: string }) {
  if (level >= 9) return null;
  const limit = LIMITS[dataClass] ?? { title: "Test version", text: "Please don't store anything important yet." };
  return (
    <div className="banner" role="alert" title={`Build level L${level} · ${dataClass} data only`}>
      <strong>{limit.title}</strong>
      <span>{limit.text}</span>
    </div>
  );
}
