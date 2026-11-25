// The only module in the client that touches the network, enforced by the
// hygiene gate. It addresses same-origin paths only — in development Vite
// proxies /api to the local server; in production a reverse proxy does the same.
// That keeps `connect-src 'self'` true and the session cookie same-site.
//
// Everything sent here is ciphertext the server cannot open, plus WebAuthn
// ceremony data. No key, no plaintext field, no passphrase.

// The one exception is the browser-extension build, whose pages live at
// chrome-extension://… and so have no same-origin server. It is given the
// server's address at build time (VITE_API_BASE, set by build-extension.mjs),
// and the server accepts it only for the exact extension origin on its
// allow-list, with a session cookie of its own (server/src/routes.js).
const BASE: string = import.meta.env.VITE_API_BASE || "/api/v1";
const CROSS_ORIGIN = /^https?:\/\//.test(BASE);

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  let res: Response;
  try {
    res = await fetch(BASE + path, {
      method,
      // Cookies are the session; they are HttpOnly and set by the server.
      // Same-origin on the website; the extension's own cookie in the extension.
      credentials: CROSS_ORIGIN ? "include" : "same-origin",
      headers: {
        ...(body === undefined ? {} : { "content-type": "application/json" }),
        // The extension's requests may carry no Origin (host permission skips
        // CORS); this tells the server to use the extension's own session.
        // Extension build only: elsewhere (the phone app) a custom header would
        // make every request need a CORS preflight the server refuses.
        ...(CROSS_ORIGIN && import.meta.env.MODE === "extension" ? { "x-sns-client": "extension" } : {}),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, "offline", "cannot reach the server");
  }

  if (res.status === 204) return undefined as T;

  let payload: unknown = null;
  try {
    payload = await res.json();
  } catch {
    payload = null;
  }

  if (!res.ok) {
    const p = payload as { code?: string; message?: string } | null;
    throw new ApiError(res.status, p?.code ?? "error", p?.message ?? `request failed (${res.status})`);
  }
  return payload as T;
}

export const api = {
  get: <T>(path: string) => request<T>("GET", path),
  post: <T>(path: string, body?: unknown) => request<T>("POST", path, body ?? {}),
  put: <T>(path: string, body?: unknown) => request<T>("PUT", path, body ?? {}),
  patch: <T>(path: string, body?: unknown) => request<T>("PATCH", path, body ?? {}),
  del: <T>(path: string) => request<T>("DELETE", path),
};

// ------------------------------------------------------------------ shapes

/** Argon2id parameters the server issued for an account key. */
export interface AccountKdf {
  memKib: number;
  iterations: number;
  parallelism: number;
}

export interface Enrolment {
  id: string;
  signPub: string;
  dhPub: string;
  platform: string;
  nonce: string;
  approverSignPub: string | null;
  approverDhPub: string | null;
  status: "pending" | "claimed" | "approved" | "rejected";
  createdAt: string;
}

export interface Pairing {
  id: string;
  deviceSignPub: string;
  deviceDhPub: string;
  vaultId: string;
  identityPub: string;
  nonce: string;
  guardianSignPub: string | null;
  guardianDhPub: string | null;
  status: "open" | "redeemed" | "confirmed" | "cancelled";
}

export interface ServerVault {
  vaultId: string;
  formatVersion: number;
  keyGeneration: number;
  header: string;
  storageBytesUsed: number;
  storageQuotaBytes: number;
}

export interface SyncDelta {
  cursor: number;
  records: Array<{
    id: string;
    revision: number;
    /** The vault key generation it was written under (a hint for ordering; the AAD binds the real one). */
    key_generation?: number;
    is_tombstone: boolean;
    cursor: number;
    envelope: string;
    content_hash: string;
  }>;
  files: Array<{
    id: string;
    revision: number;
    key_generation?: number;
    chunk_count: number;
    ciphertext_bytes: number;
    is_tombstone: boolean;
    cursor: number;
    header: string;
    content_hash: string;
  }>;
}

export const endpoints = {
  session: () => api.get<{ authenticated: boolean; guardian?: boolean }>("/auth/session"),
  registerOptions: () => api.post<{ userId: string; challengeId: string; options: unknown }>("/auth/register/options"),
  registerVerify: (challengeId: string, response: unknown) =>
    api.post<{ userId: string }>("/auth/register/verify", { challengeId, response }),
  loginOptions: () => api.post<{ challengeId: string; options: unknown }>("/auth/login/options"),
  loginVerify: (challengeId: string, response: unknown) =>
    api.post<{ userId: string }>("/auth/login/verify", { challengeId, response }),
  logout: () => api.post<{ ok: true }>("/auth/logout"),

  // Account identity keys. `salt` and `kdf` are what the client must derive
  // under; `challenge` is what it must sign. None of it is secret, and none of
  // it is useful without the passphrase.
  keyOptions: (label: string, purpose: "key_register" | "key_login") =>
    api.post<{ challengeId: string; challenge: string; salt: string; kdf: AccountKdf }>("/auth/key/options", {
      label,
      purpose,
    }),
  keyRegister: (challengeId: string, label: string, publicKey: string, signature: string) =>
    api.post<{ userId: string }>("/auth/key/register", { challengeId, label, publicKey, signature }),
  keyVerify: (challengeId: string, label: string, signature: string) =>
    api.post<{ userId?: string; twoFactorRequired?: true; ticket?: string }>("/auth/key/verify", { challengeId, label, signature }),

  // Two-step sign-in (server-side authenticator codes for the account).
  twoFactorVerify: (ticket: string, code: string) =>
    api.post<{ userId: string; usedRecoveryCode: boolean }>("/auth/2fa/verify", { ticket, code }),
  twoFactorStatus: () => api.get<{ enabled: boolean; recoveryCodesLeft: number }>("/auth/2fa"),
  twoFactorSetup: () => api.post<{ secret: string; uri: string }>("/auth/2fa/setup"),
  twoFactorEnable: (code: string) => api.post<{ recoveryCodes: string[] }>("/auth/2fa/enable", { code }),
  twoFactorDisable: (code: string) => api.post<{ ok: true }>("/auth/2fa/disable", { code }),

  getVault: () => api.get<ServerVault>("/vault"),
  /** The key generation only — for routine checks; the header stays behind getVault's limit. */
  getVaultGeneration: () => api.get<{ vaultId: string; keyGeneration: number }>("/vault/generation"),
  createVault: (formatVersion: number, keyGeneration: number, header: string) =>
    api.post<{ vaultId: string }>("/vault", { formatVersion, keyGeneration, header }),

  replaceHeader: (header: string, keyGeneration: number) =>
    api.put<{ ok: true }>("/vault/header", { header, keyGeneration }),

  pull: (since: number) => api.get<SyncDelta>(`/sync?since=${since}`),

  // The signed manifest and head attestations (Part IV). The server stores and
  // returns these; it cannot produce one, and nothing it says about them is
  // believed until the core has checked the signature.
  getManifest: () => api.get<{ counter: number; envelope: string | null }>("/manifest"),
  getManifestAt: (counter: number) => api.get<{ counter: number; envelope: string }>(`/manifest/${counter}`),
  putManifest: (counter: number, envelope: string, envelopeHash: string) =>
    api.put<{ counter: number }>("/manifest", { counter, envelope, envelopeHash }),
  putAttestation: (pubkey: string, counter: number, envelopeHash: string, attestedAt: number, signature: string) =>
    api.put<{ ok: true }>("/attestation", { pubkey, counter, envelopeHash, attestedAt, signature }),
  getAttestations: () =>
    api.get<{
      attestations: Array<{
        pubkey: string;
        counter: number;
        envelopeHash: string;
        attestedAt: number;
        signature: string;
      }>;
    }>("/attestations"),
  push: (body: unknown) => api.post<{ cursor: number }>("/sync", body),

  putChunk: (fileId: string, index: number, ciphertext: string, chunkHash: string) =>
    api.put<{ ok: true }>(`/files/${fileId}/chunks/${index}`, { ciphertext, chunkHash }),
  getChunk: (fileId: string, index: number) =>
    api.get<{ ciphertext: string }>(`/files/${fileId}/chunks/${index}`),

  audit: () => api.get<{ events: Array<{ event_type: string; created_at: string }> }>("/audit"),

  // ---- device approval (Part III §4) ----
  // Public keys and a nonce, relayed between two of the user's devices so both
  // can compute the same six digits. The approval that counts is a device
  // signature in the signed manifest, not anything the server records here.
  enrolRequest: (signPub: string, dhPub: string, platform: string, nonce: string) =>
    api.post<{ id: string }>("/enrolments", { signPub, dhPub, platform, nonce }),
  enrolments: () => api.get<{ enrolments: Enrolment[] }>("/enrolments"),
  enrolment: (id: string) => api.get<Enrolment>(`/enrolments/${id}`),
  enrolClaim: (id: string, approverSignPub: string, approverDhPub: string) =>
    api.post<{ ok: true }>(`/enrolments/${id}/claim`, { approverSignPub, approverDhPub }),
  enrolComplete: (id: string, status: "approved" | "rejected") =>
    api.post<{ ok: true }>(`/enrolments/${id}/complete`, { status }),
  attention: () => api.get<{ deviceEnrolments: number }>("/attention"),

  // ---- guardians (Part IX) ----
  pairingOpen: (deviceSignPub: string, deviceDhPub: string, vaultId: string, identityPub: string) =>
    api.post<{ id: string; code: string; nonce: string }>("/guardian-pairings", {
      deviceSignPub,
      deviceDhPub,
      vaultId,
      identityPub,
    }),
  pairing: (id: string) => api.get<Pairing>(`/guardian-pairings/${id}`),
  pairingRedeem: (code: string, guardianSignPub: string, guardianDhPub: string) =>
    api.post<Pairing>("/guardian-pairings/redeem", { code, guardianSignPub, guardianDhPub }),
  pairingConfirm: (id: string) => api.post<{ ok: true }>(`/guardian-pairings/${id}/confirm`),
  guardianRevoke: (guardianSignPub: string) => api.post<{ ok: true }>("/guardians/revoke", { guardianSignPub }),

  // ---- the relay: sealed blobs, 60 seconds, collected once ----
  relaySend: (requestId: string, guardianSignPub: string, sealed: string) =>
    api.post<{ ok: true; expiresInSeconds: number }>("/relay/requests", { requestId, guardianSignPub, sealed }),
  relayCollect: (requestId: string) =>
    api.get<{ status: "waiting" } | { status: "answered"; sealed: string }>(`/relay/requests/${requestId}/response`),
  relayInbox: () =>
    api.get<{
      requests: Array<{ requestId: string; sealed: string; createdAt: string }>;
      recent: { minute: number; day: number };
    }>("/relay/inbox"),
  relayRespond: (requestId: string, sealed: string) =>
    api.post<{ ok: true }>(`/relay/requests/${requestId}/response`, { sealed }),

  exportAudit: () => api.post<{ ok: true }>("/audit/plaintext-export"),
};
