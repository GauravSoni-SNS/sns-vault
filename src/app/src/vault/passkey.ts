// WebAuthn ceremonies.
//
// These must run on the main thread: `navigator.credentials` is not available to
// a worker. Nothing secret passes through here — a passkey assertion proves an
// identity to the server and never touches the vault key.

import { endpoints } from "./api";

const fromB64u = (s: string) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
const toB64u = (b: ArrayBuffer) =>
  btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

interface ServerOptions {
  challenge: string;
  rp?: { id?: string; name: string };
  user?: { id: string; name: string; displayName: string };
  pubKeyCredParams?: Array<{ type: "public-key"; alg: number }>;
  timeout?: number;
  authenticatorSelection?: AuthenticatorSelectionCriteria;
  allowCredentials?: Array<{ id: string; type: "public-key"; transports?: AuthenticatorTransport[] }>;
  userVerification?: UserVerificationRequirement;
}

export async function registerPasskey(): Promise<void> {
  if (!("credentials" in navigator)) throw new Error("this browser has no passkey support");
  const { challengeId, options } = await endpoints.registerOptions();
  const o = options as ServerOptions;

  const credential = (await navigator.credentials.create({
    publicKey: {
      challenge: fromB64u(o.challenge) as BufferSource,
      rp: { id: o.rp?.id, name: o.rp?.name ?? "SNS Vault" },
      user: {
        id: fromB64u(o.user?.id ?? "") as BufferSource,
        name: o.user?.name ?? "vault",
        displayName: o.user?.displayName ?? "SNS Vault",
      },
      pubKeyCredParams: o.pubKeyCredParams ?? [{ type: "public-key", alg: -7 }],
      authenticatorSelection: o.authenticatorSelection,
      timeout: o.timeout,
      attestation: "none",
    },
  })) as PublicKeyCredential | null;
  if (!credential) throw new Error("passkey creation was cancelled");

  const response = credential.response as AuthenticatorAttestationResponse;
  await endpoints.registerVerify(challengeId, {
    id: credential.id,
    rawId: toB64u(credential.rawId),
    type: credential.type,
    clientExtensionResults: credential.getClientExtensionResults(),
    response: {
      clientDataJSON: toB64u(response.clientDataJSON),
      attestationObject: toB64u(response.attestationObject),
      transports: response.getTransports?.() ?? [],
    },
  });
}

export async function signInWithPasskey(): Promise<void> {
  const { challengeId, options } = await endpoints.loginOptions();
  const o = options as ServerOptions;

  const credential = (await navigator.credentials.get({
    publicKey: {
      challenge: fromB64u(o.challenge) as BufferSource,
      rpId: o.rp?.id,
      timeout: o.timeout,
      userVerification: o.userVerification ?? "required",
      allowCredentials: o.allowCredentials?.map((c) => ({
        id: fromB64u(c.id) as BufferSource,
        type: "public-key" as const,
        transports: c.transports,
      })),
    },
  })) as PublicKeyCredential | null;
  if (!credential) throw new Error("sign-in was cancelled");

  const response = credential.response as AuthenticatorAssertionResponse;
  await endpoints.loginVerify(challengeId, {
    id: credential.id,
    rawId: toB64u(credential.rawId),
    type: credential.type,
    clientExtensionResults: credential.getClientExtensionResults(),
    response: {
      clientDataJSON: toB64u(response.clientDataJSON),
      authenticatorData: toB64u(response.authenticatorData),
      signature: toB64u(response.signature),
      userHandle: response.userHandle ? toB64u(response.userHandle) : null,
    },
  });
}

export async function signOut(): Promise<void> {
  await endpoints.logout();
}
