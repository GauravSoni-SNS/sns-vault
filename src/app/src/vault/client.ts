// Page-side handle to the vault worker. Typed RPC over postMessage, plus a
// subscription channel for the locks the worker initiates on its own.

import { friendly } from "./friendly";
import { isEvent, type Api, type Event, type Method, type Request, type Response } from "./protocol";

const worker = new Worker(new URL("./vault.worker.ts", import.meta.url), {
  type: "module",
  name: "sns-vault-core",
});

let nextRid = 1;
const pending = new Map<number, { resolve: (v: unknown) => void; reject: (e: Error) => void }>();
const listeners = new Set<(e: Event) => void>();

/**
 * Development-only record of everything crossing the worker boundary, used by
 * the AT-25 sweep to prove no key material passes through. `import.meta.env.DEV`
 * is a compile-time constant, so this block is absent from production bundles.
 */
const ipcLog: unknown[] = [];
if (import.meta.env.DEV) {
  (globalThis as unknown as { __snsIpcLog: unknown[] }).__snsIpcLog = ipcLog;
}

worker.onmessage = (ev: MessageEvent<Response | Event>) => {
  const msg = ev.data;
  if (import.meta.env.DEV) ipcLog.push({ dir: "in", msg });

  if (isEvent(msg)) {
    for (const fn of listeners) fn(msg);
    return;
  }
  const p = pending.get(msg.rid);
  if (!p) return;
  pending.delete(msg.rid);
  if (msg.ok) p.resolve(msg.result);
  // Every screen shows the worker's errors through `friendly`, so the person
  // reads what to do rather than which check failed.
  else p.reject(new Error(friendly(msg.error)));
};

worker.onerror = (ev) => {
  const err = new Error(ev.message || "vault worker crashed");
  for (const p of pending.values()) p.reject(err);
  pending.clear();
};

export function call<M extends Method>(method: M, params: Api[M][0], transfer: Transferable[] = []): Promise<Api[M][1]> {
  const rid = nextRid++;
  const req: Request<M> = { rid, method, params };
  if (import.meta.env.DEV) {
    // Passphrase buffers are transferred, so record only their shape.
    ipcLog.push({ dir: "out", msg: transfer.length ? { rid, method, params: "[transferred]" } : req });
  }
  return new Promise((resolve, reject) => {
    pending.set(rid, { resolve: resolve as (v: unknown) => void, reject });
    worker.postMessage(req, transfer);
  });
}

/** Subscribe to worker-initiated events (auto-lock, lock countdown). */
export function onEvent(fn: (e: Event) => void): () => void {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

/**
 * Encode a passphrase for transfer to the worker.
 *
 * The buffer is *transferred*, not copied: after postMessage it is detached on
 * this side, and the core zeroizes its copy on arrival. The JS string the user
 * typed cannot be wiped — JavaScript strings are immutable — which is why the
 * callers clear their input state immediately after calling this.
 */
export function passphraseBytes(p: string): Uint8Array {
  return new TextEncoder().encode(p);
}
