import type { ReactNode } from "react";
import { Icon } from "./Icon";
import { VaultDial } from "./VaultDial";

// The layout every screen before the vault opens shares: a green-lacquer plate
// on the left that says what this place is, and the one thing to do on the
// right. Unlock, create, recover and restore all look like the same door, so a
// person who has been to one knows where they are at the others.

export function Door({
  title,
  tagline,
  dial = "idle",
  dialStatus,
  showPromises = true,
  children,
}: {
  title: string;
  tagline: string;
  dial?: "idle" | "spinning" | "open";
  dialStatus?: string;
  showPromises?: boolean;
  children: ReactNode;
}) {
  return (
    <div className="door">
      <section className="door-plate" aria-label="SNS Vault">
        <VaultDial state={dial} status={dialStatus} />
        <h1>{title}</h1>
        <p>{tagline}</p>
        {showPromises && (
          <ul className="promises">
            <li>
              <Icon name="lock" />
              <span>Only you can open it — not us, not anyone else. Your main password never leaves this device.</span>
            </li>
            <li>
              <Icon name="shield" />
              <span>Everything is locked (encrypted) right here, before it is saved or sent anywhere.</span>
            </li>
            <li>
              <Icon name="lifebuoy" />
              <span>Forgot your password? 24 backup words on paper get you back in.</span>
            </li>
          </ul>
        )}
      </section>
      <section className="door-form">{children}</section>
    </div>
  );
}
