// Reports user activity and tab visibility to the worker.
//
// The page does not decide when to lock — it only says what happened. The worker
// owns the timers, because a page timer stops firing when the tab is throttled,
// which is exactly when the machine is unattended.

import { call } from "./client";

const ACTIVITY_EVENTS = ["pointerdown", "keydown", "wheel", "touchstart", "focus"] as const;
/** Throttle: one message per this interval, no matter how much the user moves. */
const THROTTLE_MS = 5_000;

export function startActivityReporting(): () => void {
  let last = 0;

  const touch = () => {
    const now = Date.now();
    if (now - last < THROTTLE_MS) return;
    last = now;
    void call("touch", undefined).catch(() => {});
  };

  const visibility = () => {
    void call("visibility", { hidden: document.visibilityState === "hidden" }).catch(() => {});
    if (document.visibilityState === "visible") touch();
  };

  // Lock on the way out. Best effort: `pagehide` is the most reliable of a bad
  // set, and if it does not arrive the worker dies with the page anyway.
  const leaving = () => {
    void call("lock", { reason: "shutdown" }).catch(() => {});
  };

  for (const ev of ACTIVITY_EVENTS) window.addEventListener(ev, touch, { passive: true, capture: true });
  document.addEventListener("visibilitychange", visibility);
  window.addEventListener("pagehide", leaving);
  window.addEventListener("freeze", leaving);
  visibility();

  return () => {
    for (const ev of ACTIVITY_EVENTS) window.removeEventListener(ev, touch, { capture: true });
    document.removeEventListener("visibilitychange", visibility);
    window.removeEventListener("pagehide", leaving);
    window.removeEventListener("freeze", leaving);
  };
}
