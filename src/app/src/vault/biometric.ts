// Face and fingerprint, page side.
//
// `navigator.credentials` exists only on the page, so the ceremony runs here —
// but the challenge comes from the worker and the answer goes straight back to
// it, where it is verified (webauthn-verify.ts). This file decides nothing.

import { call } from "./client";
import { b64uDecode, b64uEncode } from "./webauthn-verify";

/** Whether this device has a built-in face/fingerprint/PIN authenticator the browser can use. */
export async function biometricAvailable(): Promise<boolean> {
  try {
    return (
      typeof PublicKeyCredential !== "undefined" &&
      (await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable())
    );
  } catch {
    return false;
  }
}

function cancelled(e: unknown): Error {
  // The operating system's own dialog was closed or timed out.
  if (e instanceof DOMException && (e.name === "NotAllowedError" || e.name === "AbortError")) {
    return new Error("Face or fingerprint check was cancelled.");
  }
  return e instanceof Error ? e : new Error(String(e));
}

/** Set up face/fingerprint for this vault on this device. */
export async function setUpBiometric(): Promise<void> {
  const begin = await call("biometricRegisterBegin", undefined);
  let credential: PublicKeyCredential | null;
  try {
    credential = (await navigator.credentials.create({
      publicKey: {
        challenge: b64uDecode(begin.challenge) as BufferSource,
        rp: { id: begin.rpId, name: "SNS Vault" },
        user: {
          id: b64uDecode(begin.userId) as BufferSource,
          name: "SNS Vault",
          displayName: "SNS Vault on this device",
        },
        pubKeyCredParams: [
          { type: "public-key", alg: -7 },
          { type: "public-key", alg: -257 },
        ],
        authenticatorSelection: {
          authenticatorAttachment: "platform",
          userVerification: "required",
          residentKey: "discouraged",
        },
        timeout: 60_000,
        attestation: "none",
      },
    })) as PublicKeyCredential | null;
  } catch (e) {
    throw cancelled(e);
  }
  if (!credential) throw new Error("Face or fingerprint check was cancelled.");
  const r = credential.response as AuthenticatorAttestationResponse;
  const publicKey = r.getPublicKey?.();
  if (!publicKey) throw new Error("This browser is too old to use face or fingerprint here. Update it and try again.");
  await call("biometricRegisterFinish", {
    credentialId: b64uEncode(new Uint8Array(credential.rawId)),
    clientDataJSON: b64uEncode(new Uint8Array(r.clientDataJSON)),
    authenticatorData: b64uEncode(new Uint8Array(r.getAuthenticatorData())),
    publicKey: b64uEncode(new Uint8Array(publicKey)),
    alg: r.getPublicKeyAlgorithm(),
  });
}

/** Ask the device to check the person's face or fingerprint. Resolves when the worker accepts it. */
export async function confirmWithBiometric(): Promise<void> {
  const begin = await call("biometricConfirmBegin", undefined);
  let credential: PublicKeyCredential | null;
  try {
    credential = (await navigator.credentials.get({
      publicKey: {
        challenge: b64uDecode(begin.challenge) as BufferSource,
        rpId: begin.rpId,
        allowCredentials: [{ type: "public-key", id: b64uDecode(begin.credentialId) as BufferSource, transports: ["internal"] }],
        userVerification: "required",
        timeout: 60_000,
      },
    })) as PublicKeyCredential | null;
  } catch (e) {
    throw cancelled(e);
  }
  if (!credential) throw new Error("Face or fingerprint check was cancelled.");
  const r = credential.response as AuthenticatorAssertionResponse;
  await call("biometricConfirmFinish", {
    credentialId: b64uEncode(new Uint8Array(credential.rawId)),
    clientDataJSON: b64uEncode(new Uint8Array(r.clientDataJSON)),
    authenticatorData: b64uEncode(new Uint8Array(r.authenticatorData)),
    signature: b64uEncode(new Uint8Array(r.signature)),
  });
}
