import { useEffect, useState } from "react";
import { call } from "../vault/client";
import type { Api } from "../vault/protocol";
import { Icon } from "./Icon";

// "Password check": weak passwords and passwords used on more than one site.
//
// The check runs in the vault worker; this page only ever sees titles and
// reasons. Each finding has one button — open that login and change it.

type Report = Api["passwordHealth"][1];

export function HealthPanel({ onOpen }: { onOpen: (id: string) => void }) {
  const [report, setReport] = useState<Report | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    call("passwordHealth", undefined).then(setReport, (e: unknown) => setError(e instanceof Error ? e.message : String(e)));
  }, []);

  if (error) return <div className="card narrow settings error">{error}</div>;
  if (!report) return <div className="card narrow settings muted">Checking your passwords…</div>;

  const problems = report.weak.length + report.reused.length;
  const good = report.checked - new Set([...report.weak.map((w) => w.id), ...report.reused.flatMap((r) => r.ids)]).size;

  return (
    <div className="card narrow settings">
      <span className="eyebrow">Password check</span>
      <h2>
        {report.checked === 0
          ? "No passwords to check yet"
          : problems === 0
            ? "All your passwords look good"
            : `${problems} thing${problems === 1 ? "" : "s"} to fix`}
      </h2>
      <p className="muted">
        Checked here on this device — your passwords are never sent anywhere for this.
        {report.checked > 0 && ` ${good} of ${report.checked} passwords are fine.`}
      </p>

      {report.reused.length > 0 && (
        <>
          <h3>Used on more than one site</h3>
          <p className="small muted">
            If one of these sites leaks your password, the others can be opened with it too. Give each site its own
            password — the <em>Generate</em> button in the editor makes one for you.
          </p>
          <ul className="health-list">
            {report.reused.map((g, i) => (
              <li key={i}>
                <span>
                  <strong>Same password on {g.ids.length} sites:</strong> {g.titles.join(", ")}
                </span>
                <div className="row wrap">
                  {g.ids.map((id, j) => (
                    <button key={id} type="button" onClick={() => onOpen(id)}>
                      Open {g.titles[j]}
                    </button>
                  ))}
                </div>
              </li>
            ))}
          </ul>
        </>
      )}

      {report.weak.length > 0 && (
        <>
          <h3>Weak passwords</h3>
          <ul className="health-list">
            {report.weak.map((w) => (
              <li key={w.id}>
                <span>
                  <strong>{w.title || "(untitled)"}</strong> — {w.reason}
                </span>
                <button type="button" onClick={() => onOpen(w.id)}>
                  Open and change
                </button>
              </li>
            ))}
          </ul>
        </>
      )}

      {problems === 0 && report.checked > 0 && (
        <p className="hint">
          <Icon name="check" /> No weak or repeated passwords. Check again after you add new ones.
        </p>
      )}
      {report.guardedSkipped > 0 && (
        <p className="small muted">
          {report.guardedSkipped} protected item{report.guardedSkipped === 1 ? " was" : "s were"} not checked — they open
          only with your second device.
        </p>
      )}
    </div>
  );
}
