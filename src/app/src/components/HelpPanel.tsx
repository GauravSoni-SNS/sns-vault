import type { ReactNode } from "react";
import { Icon } from "./Icon";

// The short guide.
//
// Written for someone who has never used a password manager, and checked
// against what the app actually does — every answer here describes a button
// that exists. Two rules: no word a person would have to look up, and no
// promise the product cannot keep (the master specification forbids claims
// that are not backed by a test; this page is held to the same standard).
//
// Order is what a newcomer asks first: what is this, how do I use it, then
// "how do I…" questions, and the word list last for whoever wants it.

export type HelpTarget = "safety" | "confirm" | "keys" | "sync" | "backup" | "devices" | "guardians" | "settings" | "passwords";

export function HelpPanel({ onGo }: { onGo: (where: HelpTarget) => void }) {
  return (
    <div className="stack help" style={{ maxWidth: 720 }}>
      <div className="page-head">
        <span className="eyebrow">Help</span>
        <h1>How SNS Vault works</h1>
        <p>A two-minute read. No technical words, promise.</p>
      </div>

      <section className="card">
        <span className="eyebrow">What is it?</span>
        <p>
          SNS Vault is a locked box for your <strong>passwords</strong> and <strong>important documents</strong> (ID
          cards, certificates, contracts). You remember <strong>one main password</strong>; the vault remembers all the
          others.
        </p>
        <p>
          Everything is locked on your own device before it goes anywhere. We can't see inside — so keep your main
          password and your backup words safe, because nobody can reset them for you.
        </p>
      </section>

      <section className="card">
        <span className="eyebrow">How to use it</span>
        <ol className="habits">
          <li>
            <strong>Save a password:</strong> go to <Go onClick={() => onGo("passwords")}>Passwords</Go> → <em>New</em>,
            type the website, your username and the password, and press <em>Save</em>.
          </li>
          <li>
            <strong>Use a password:</strong> open Passwords, find it with the search box, and press the copy button next
            to it. Then paste it into the website.
          </li>
          <li>
            <strong>Save a document:</strong> go to Documents → <em>Add</em> and pick the file or photo.
          </li>
          <li>
            <strong>When you're done:</strong> press <em>Lock vault</em> at the bottom of the menu. It also locks by
            itself when you step away.
          </li>
        </ol>
      </section>

      <section className="card">
        <span className="eyebrow">How do I…?</span>
        <div className="faq">
          <Faq q="…get back in if I forget my main password?">
            On the locked screen, choose <em>"I forgot my password — use my 24 backup words"</em>. Type the words, then
            choose a new main password. You'll get new backup words to write down.
          </Faq>
          <Faq q="…replace my backup words if I lose the paper?">
            While your vault is open: <Go onClick={() => onGo("keys")}>Safety → Backup words</Go> →{" "}
            <em>Replace backup words</em>. The old words stop working straight away.
          </Faq>
          <Faq q="…use my vault on a new phone or computer?">
            First turn on <Go onClick={() => onGo("sync")}>Safety → Online copy</Go> on this device. Then open SNS Vault
            on the new one and choose <em>"Open my vault on this device (sign in)"</em>. Approve it from this device under{" "}
            <Go onClick={() => onGo("devices")}>Safety → Your devices</Go> — check that the six numbers match on both
            screens.
          </Faq>
          <Faq q="…show passwords with my face, fingerprint or phone?">
            Go to <Go onClick={() => onGo("confirm")}>Safety → Phone code or face</Go>. Turn on face or fingerprint
            (Windows Hello, Touch ID), or connect a code app on your phone (Google Authenticator, Microsoft Authenticator,
            Authy). Opening the vault itself still uses your main password.
          </Faq>
          <Faq q="…make sure I never lose anything?">
            Do the three things on the Home page: write down your backup words, turn on the online copy, and save a{" "}
            <Go onClick={() => onGo("backup")}>backup file</Go> now and then. Keep the file somewhere other than this
            computer, like a USB stick.
          </Faq>
          <Faq q="…stop someone signing in to my account with just my password?">
            Turn on <em>Two-step sign-in</em> under <Go onClick={() => onGo("sync")}>Safety → Online copy</Go>. Signing
            in on a new device will then also ask for a 6-digit code from your phone.
          </Faq>
          <Faq q="…change how fast it locks itself?">
            <Go onClick={() => onGo("settings")}>Safety → Auto-lock</Go>.
          </Faq>
          <Faq q="…tell the online copy and a backup file apart?">
            The online copy keeps all your devices the same — so if you delete something by mistake, it's deleted
            everywhere. A backup file is a snapshot you keep yourself; nothing you do later changes it.
          </Faq>
          <Faq q="…know what the SNS Vault server can see?">
            Only your email address, how many locked items you have, roughly how big they are, and when they change. Not
            your passwords, not their names or websites, not your documents, and not your main password.
          </Faq>
          <Faq q="…know why opening takes a few seconds?">
            It's on purpose. That short pause makes guessing your main password extremely slow for anyone trying — a few
            seconds for you, years for them.
          </Faq>
          <Faq q="…know if I can store my real passwords now?">
            Not yet. This is a trial version — that's what the coloured bar at the top says. Please use test passwords
            until the independent security check is finished.
          </Faq>
        </div>
      </section>

      <section className="card">
        <span className="eyebrow">Three habits that keep you safe</span>
        <ol className="habits">
          <li>
            <strong>Write the backup words on paper</strong> and keep them away from this computer.
          </li>
          <li>
            <strong>Use a long main password</strong> — five or six random words beat a short complicated password.
          </li>
          <li>
            <strong>Check the six numbers every time</strong> you add a device. If they don't match, stop.
          </li>
        </ol>
      </section>

      <section className="card">
        <span className="eyebrow">Words you may see</span>
        <dl className="glossary">
          <Term name="Main password">
            The one password you remember. It opens your vault. Nobody can reset it for you — not even us.
          </Term>
          <Term name="Backup words">
            24 words on paper that get you back in if you forget your main password. Anyone holding them can get in
            too, so keep them like a house key.
          </Term>
          <Term name="Online copy">
            A locked copy of your vault on our server, so you can use other devices and nothing is lost if one breaks.
            We can't read it.
          </Term>
          <Term name="Backup file">A locked file with everything in it, that you save and keep yourself.</Term>
          <Term name="Lock">Closes the vault. Your main password (or backup words) is needed to open it again.</Term>
          <Term name="Encrypted">Scrambled so that only the right password can turn it back into something readable.</Term>
          <Term name="Second-device approval">
            Advanced, optional. For your most important passwords: another device of yours — usually your phone — must
            say yes before they open. In the app this device is called a "guardian".
          </Term>
        </dl>
        <button type="button" className="link" onClick={() => onGo("safety")}>
          Go to Safety →
        </button>
      </section>
    </div>
  );
}

function Term({ name, children }: { name: string; children: ReactNode }) {
  return (
    <div className="term">
      <dt>{name}</dt>
      <dd>{children}</dd>
    </div>
  );
}

function Faq({ q, children }: { q: string; children: ReactNode }) {
  return (
    <details>
      <summary>
        <Icon name="help" />
        How do I {q.replace(/^…/, "")}
      </summary>
      <p>{children}</p>
    </details>
  );
}

function Go({ onClick, children }: { onClick: () => void; children: ReactNode }) {
  return (
    <button type="button" className="link inline" onClick={onClick}>
      {children}
    </button>
  );
}
