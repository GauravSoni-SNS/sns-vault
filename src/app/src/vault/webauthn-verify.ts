// Face and fingerprint confirmation, verified here.
//
// The browser's WebAuthn API asks the operating system (Windows Hello, Touch
// ID, Face ID, Android biometrics) to check the person and sign a challenge
// with a key that never leaves the device's secure hardware. This file checks
// that signature — in the vault worker, not the page — so a script in the page
// cannot simply claim "the person looked at the camera".
//
// What is checked, every time:
//   * the challenge is the one-time value the worker issued, and fresh;
//   * the request came from this vault's own origin, not a frame or another site;
//   * the authenticator says the person was present AND verified (face,
//     fingerprint or device PIN) — presence alone, a tap, is not enough;
//   * the signature verifies under the key registered for this device;
//   * the signature counter moved forward, where the authenticator keeps one —
//     a counter going backwards is how a cloned credential shows itself.
//
// Supported key types: ES256 (most authenticators) and RS256 (Windows Hello).

export const ALG_ES256 = -7;
export const ALG_RS256 = -257;
export const SUPPORTED_ALGS = [ALG_ES256, ALG_RS256] as const;

const FLAG_UP = 0x01; // user present
const FLAG_UV = 0x04; // user verified (biometric or device PIN)

export interface Registered {
  credentialId: string; // base64url
  spki: string; // base64, the public key
  alg: number;
  signCount: number;
}

export interface RegistrationInput {
  credentialId: string;
  clientDataJSON: string; // base64url
  authenticatorData: string; // base64url
  publicKey: string; // base64url SPKI DER, from AuthenticatorAttestationResponse.getPublicKey()
  alg: number;
}

export interface AssertionInput {
  credentialId: string;
  clientDataJSON: string;
  authenticatorData: string;
  signature: string;
}

export interface Expected {
  challenge: string; // base64url
  origin: string;
  rpId: string;
}

export function b64uDecode(s: string): Uint8Array {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4);
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
}

export function b64uEncode(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64Encode(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

function b64Decode(s: string): Uint8Array {
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
}

async function sha256(bytes: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes as BufferSource));
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

function checkClientData(raw: Uint8Array, type: "webauthn.create" | "webauthn.get", expected: Expected): void {
  let data: { type?: string; challenge?: string; origin?: string; crossOrigin?: boolean };
  try {
    data = JSON.parse(new TextDecoder().decode(raw));
  } catch {
    throw new Error("the face or fingerprint response could not be read");
  }
  if (data.type !== type) throw new Error("the face or fingerprint response was for a different action");
  if (data.challenge !== expected.challenge) throw new Error("the face or fingerprint response was for an old request — try again");
  if (data.origin !== expected.origin || data.crossOrigin === true) {
    throw new Error("the face or fingerprint response did not come from this vault");
  }
}

async function checkAuthData(authData: Uint8Array, rpId: string): Promise<{ signCount: number }> {
  if (authData.length < 37) throw new Error("the face or fingerprint response was incomplete");
  const rpIdHash = authData.subarray(0, 32);
  if (!sameBytes(rpIdHash, await sha256(new TextEncoder().encode(rpId)))) {
    throw new Error("the face or fingerprint response was for a different site");
  }
  const flags = authData[32]!;
  if (!(flags & FLAG_UP)) throw new Error("the device did not confirm you were present");
  if (!(flags & FLAG_UV)) {
    throw new Error("the device did not check your face, fingerprint or PIN — turn on Windows Hello or your device lock");
  }
  const signCount = ((authData[33]! << 24) | (authData[34]! << 16) | (authData[35]! << 8) | authData[36]!) >>> 0;
  return { signCount };
}

function importParams(alg: number): RsaHashedImportParams | EcKeyImportParams {
  if (alg === ALG_ES256) return { name: "ECDSA", namedCurve: "P-256" };
  if (alg === ALG_RS256) return { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
  throw new Error("this device's face or fingerprint key type is not supported");
}

/** Check a new face/fingerprint registration and return what to keep. */
export async function verifyRegistration(input: RegistrationInput, expected: Expected): Promise<Registered> {
  if (!(SUPPORTED_ALGS as readonly number[]).includes(input.alg)) {
    throw new Error("this device's face or fingerprint key type is not supported");
  }
  checkClientData(b64uDecode(input.clientDataJSON), "webauthn.create", expected);
  const { signCount } = await checkAuthData(b64uDecode(input.authenticatorData), expected.rpId);
  const spki = b64uDecode(input.publicKey);
  // Importing proves the key is well-formed and of the claimed type.
  await crypto.subtle.importKey("spki", spki as BufferSource, importParams(input.alg), false, ["verify"]);
  if (!input.credentialId || b64uDecode(input.credentialId).length < 16) {
    throw new Error("the face or fingerprint registration had no usable id");
  }
  return { credentialId: input.credentialId, spki: b64Encode(spki), alg: input.alg, signCount };
}

/**
 * Check a face/fingerprint confirmation. Returns the new signature counter to
 * store; throws with a plain reason if anything is wrong.
 */
export async function verifyAssertion(input: AssertionInput, registered: Registered, expected: Expected): Promise<number> {
  if (input.credentialId !== registered.credentialId) throw new Error("that face or fingerprint is not the one set up for this vault");
  const clientData = b64uDecode(input.clientDataJSON);
  checkClientData(clientData, "webauthn.get", expected);
  const authData = b64uDecode(input.authenticatorData);
  const { signCount } = await checkAuthData(authData, expected.rpId);

  // A counter that does not move forward, where the authenticator keeps one,
  // suggests a cloned credential.
  if ((signCount !== 0 || registered.signCount !== 0) && signCount <= registered.signCount) {
    throw new Error("this face or fingerprint key looks copied — remove it and set it up again");
  }

  const signed = new Uint8Array(authData.length + 32);
  signed.set(authData, 0);
  signed.set(await sha256(clientData), authData.length);

  const key = await crypto.subtle.importKey("spki", b64Decode(registered.spki) as BufferSource, importParams(registered.alg), false, ["verify"]);
  let sig = b64uDecode(input.signature);
  let algo: AlgorithmIdentifier | EcdsaParams = { name: "RSASSA-PKCS1-v1_5" };
  if (registered.alg === ALG_ES256) {
    sig = derToRaw(sig, 32);
    algo = { name: "ECDSA", hash: "SHA-256" };
  }
  const ok = await crypto.subtle.verify(algo, key, sig as BufferSource, signed as BufferSource);
  if (!ok) throw new Error("the face or fingerprint signature did not verify");
  return signCount;
}

/** WebAuthn ES256 signatures are DER; WebCrypto wants r ‖ s, each `size` bytes. */
export function derToRaw(der: Uint8Array, size: number): Uint8Array {
  let i = 0;
  if (der[i++] !== 0x30) throw new Error("bad signature encoding");
  let len = der[i++]!;
  if (len & 0x80) i += len & 0x7f;
  const out = new Uint8Array(size * 2);
  for (let part = 0; part < 2; part++) {
    if (der[i++] !== 0x02) throw new Error("bad signature encoding");
    len = der[i++]!;
    let int = der.subarray(i, i + len);
    i += len;
    while (int.length > size && int[0] === 0) int = int.subarray(1);
    if (int.length > size) throw new Error("bad signature encoding");
    out.set(int, part * size + (size - int.length));
  }
  return out;
}
