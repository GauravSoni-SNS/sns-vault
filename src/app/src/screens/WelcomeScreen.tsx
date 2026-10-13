import { Door } from "../components/Door";

// The first screen on a device with no vault (new flow, 2026-10-13): two
// choices and nothing else to understand. The rarer ways in — a backup file,
// becoming a guardian — sit below, small.

export function WelcomeScreen({
  onCreate,
  onSignIn,
  onRestore,
  onGuardian,
}: {
  onCreate: () => void;
  onSignIn: () => void;
  onRestore: () => void;
  onGuardian: () => void;
}) {
  return (
    <Door
      title="SNS Vault"
      tagline="Your passwords and important documents, locked so only you can open them."
      dialStatus="Welcome"
    >
      <div className="card welcome">
        <h2>Welcome</h2>
        <p className="muted">One account works on the website, the desktop and phone apps, and the browser extension.</p>
        <div className="welcome-actions">
          <button type="button" className="primary big block" onClick={onCreate}>
            Create a free account
          </button>
          <button type="button" className="big block secondary-strong" onClick={onSignIn}>
            I already have an account — Sign in
          </button>
        </div>
        <div className="divider" />
        <div className="door-links">
          <span className="eyebrow">Other ways in</span>
          <button type="button" className="link" onClick={onRestore}>
            Bring my vault back from a backup file
          </button>
          <button type="button" className="link" onClick={onGuardian}>
            Use this device to approve my important passwords (advanced)
          </button>
        </div>
      </div>
    </Door>
  );
}
