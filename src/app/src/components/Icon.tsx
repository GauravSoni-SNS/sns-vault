// A small, hand-drawn icon set. Inline SVG only: the production CSP allows no
// remote images or fonts, and an icon font would need one of those.
//
// Every icon is a 24-unit stroke drawing in `currentColor`, so it takes its
// colour from the text around it and needs no theme of its own.

export type IconName =
  | "key"
  | "file"
  | "devices"
  | "guardian"
  | "lifebuoy"
  | "archive"
  | "sync"
  | "gear"
  | "lock"
  | "plus"
  | "search"
  | "check"
  | "shield"
  | "eye"
  | "sun"
  | "moon"
  | "arrow-left"
  | "export"
  | "seal"
  | "vault"
  | "home"
  | "help"
  | "face"
  | "phone"
  | "copy"
  | "team";

const PATHS: Record<IconName, string> = {
  team: "M9 11a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7ZM2.5 20c0-3.6 2.9-6.5 6.5-6.5s6.5 2.9 6.5 6.5M16 11a3 3 0 1 0 0-6M17.5 13.6c2.4.6 4 2.8 4 5.4",
  key: "M14.5 9.5a4 4 0 1 1-1.2-2.8M13.3 6.7 20 13.4l-2 2-1.5-1.5-1.5 1.5-1.4-1.4M8.5 13.5a1 1 0 1 1 0-2 1 1 0 0 1 0 2Z",
  file: "M6 3h8l4 4v14H6zM14 3v4h4M9 12h6M9 16h6",
  devices: "M3 5h13v9H3zM1.5 17h16M19 8h3.5v11H19zM20.5 17h.1",
  guardian: "M12 3 19 6v5c0 4.6-3 8.4-7 10-4-1.6-7-5.4-7-10V6zM9 12l2 2 4-4",
  lifebuoy: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18ZM12 16a4 4 0 1 0 0-8 4 4 0 0 0 0 8ZM5.6 5.6l3.6 3.6M14.8 14.8l3.6 3.6M18.4 5.6l-3.6 3.6M9.2 14.8l-3.6 3.6",
  archive: "M3 4h18v4H3zM5 8v12h14V8M10 12h4",
  sync: "M20 11a8 8 0 0 0-14.3-4.9M4 4v4h4M4 13a8 8 0 0 0 14.3 4.9M20 20v-4h-4",
  gear: "M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6ZM19.4 13a7.6 7.6 0 0 0 0-2l2-1.5-2-3.4-2.3 1a7.4 7.4 0 0 0-1.7-1L15 3.5h-4l-.4 2.6a7.4 7.4 0 0 0-1.7 1l-2.3-1-2 3.4 2 1.5a7.6 7.6 0 0 0 0 2l-2 1.5 2 3.4 2.3-1a7.4 7.4 0 0 0 1.7 1l.4 2.6h4l.4-2.6a7.4 7.4 0 0 0 1.7-1l2.3 1 2-3.4z",
  lock: "M6 11h12v10H6zM8.5 11V8a3.5 3.5 0 1 1 7 0v3M12 15v2",
  plus: "M12 5v14M5 12h14",
  search: "M11 18a7 7 0 1 0 0-14 7 7 0 0 0 0 14ZM20 20l-4-4",
  check: "M5 12.5 10 17l9-10",
  shield: "M12 3 19 6v5c0 4.6-3 8.4-7 10-4-1.6-7-5.4-7-10V6z",
  eye: "M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12ZM12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6Z",
  sun: "M12 17a5 5 0 1 0 0-10 5 5 0 0 0 0 10ZM12 1.5v2M12 20.5v2M4.2 4.2l1.4 1.4M18.4 18.4l1.4 1.4M1.5 12h2M20.5 12h2M4.2 19.8l1.4-1.4M18.4 5.6l1.4-1.4",
  moon: "M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5Z",
  "arrow-left": "M19 12H5M11 6l-6 6 6 6",
  export: "M12 3v12M7 8l5-5 5 5M4 15v5h16v-5",
  seal: "M12 2.5l1.9 1.6 2.4-.4.9 2.3 2.3.9-.4 2.4 1.6 1.9-1.6 1.9.4 2.4-2.3.9-.9 2.3-2.4-.4L12 21.5l-1.9-1.6-2.4.4-.9-2.3-2.3-.9.4-2.4L3.3 12l1.6-1.9-.4-2.4 2.3-.9.9-2.3 2.4.4zM9 12.3l2 2 4-4.3",
  home: "M3 11 12 3l9 8M5 9.5V21h5v-6h4v6h5V9.5",
  face: "M4 8V6a2 2 0 0 1 2-2h2M16 4h2a2 2 0 0 1 2 2v2M20 16v2a2 2 0 0 1-2 2h-2M8 20H6a2 2 0 0 1-2-2v-2M9 9.5v1M15 9.5v1M12 9.5v3.5h-1M9.5 16a4 4 0 0 0 5 0",
  phone: "M8 2.5h8a1.5 1.5 0 0 1 1.5 1.5v16a1.5 1.5 0 0 1-1.5 1.5H8A1.5 1.5 0 0 1 6.5 20V4A1.5 1.5 0 0 1 8 2.5ZM11 18.5h2",
  copy: "M9 9h11v11H9zM5 15H4V4h11v1",
  help: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18ZM9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.6.3-1 .9-1 1.6v.6M12 17.2h.01",
  vault: "M3 4h18v16H3zM16 12a4 4 0 1 1-8 0 4 4 0 0 1 8 0ZM12 8v1.5M12 14.5V16M3 8h1.5M3 16h1.5",
};

export function Icon({ name, title }: { name: IconName; title?: string }) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.6}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden={title ? undefined : true}
      role={title ? "img" : undefined}
    >
      {title && <title>{title}</title>}
      <path d={PATHS[name]} />
    </svg>
  );
}

/** The brand mark: a vault door with a brass dial. */
export function Logo() {
  return (
    <svg className="logo" viewBox="0 0 32 32" aria-hidden>
      <rect x="3" y="4" width="26" height="24" rx="4" fill="none" stroke="currentColor" strokeWidth="1.8" />
      <circle cx="17" cy="16" r="6.5" fill="none" stroke="currentColor" strokeWidth="1.8" />
      <circle cx="17" cy="16" r="1.6" fill="currentColor" />
      <path d="M17 9.5v2.2M17 20.3v2.2M10.5 16h2.2M21.3 16h2.2" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
      <path d="M6.5 11v2.5M6.5 18.5V21" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" />
    </svg>
  );
}
