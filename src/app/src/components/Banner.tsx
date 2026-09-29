// The data-class banner (ROADMAP_AND_PHASES.md §1, "Data authorization").
// Its content comes from constants compiled into the Rust core, and it has no
// close button: below L7 it must not be dismissable.

const LIMITS: Record<string, string> = {
  SYNTHETIC: "Test data only. Do not store any real password here.",
  THROWAWAY: "Throwaway test accounts only.",
  LOW: "Low-value credentials only. No financial or client data.",
  REAL: "Real credentials permitted. No client documents.",
  SENSITIVE: "All data classes permitted.",
};

export function Banner({ level, dataClass }: { level: number; dataClass: string }) {
  if (level >= 9) return null;
  return (
    <div className="banner" role="alert">
      <strong>
        Build level L{level} · {dataClass} data only
      </strong>
      <span>{LIMITS[dataClass] ?? "Restricted build."}</span>
    </div>
  );
}
