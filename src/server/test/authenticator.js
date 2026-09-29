// A software WebAuthn authenticator, for tests only.
//
// Driving a real passkey needs hardware or a browser's virtual authenticator,
// neither of which is available to an automated run. This implements the
// authenticator half of WebAuthn with node:crypto, so the *server's verification
// logic* — challenge binding, origin binding, signature checking, the sign
// counter — is genuinely exercised rather than mocked out.

import { createHash, createSign, generateKeyPairSync, randomBytes } from "node:crypto";

const b64u = (buf) => Buffer.from(buf).toString("base64url");

/** Minimal CBOR encoder, enough for an unattested COSE credential record. */
function cborBytes(b) {
  return Buffer.concat([cborHead(2, b.length), Buffer.from(b)]);
}
function cborText(s) {
  const b = Buffer.from(s, "utf8");
  return Buffer.concat([cborHead(3, b.length), b]);
}
function cborUint(n) {
  return cborHead(0, n);
}
/**
 * Major type 1. CBOR encodes a negative integer n as the argument (-1 - n), so
 * -7 is written with argument 6. Passing the value straight through produces a
 * corrupt head byte — which is exactly the bug this comment exists to prevent.
 */
function cborNegative(value) {
  return cborHead(1, -1 - value);
}
function cborMap(pairs) {
  return Buffer.concat([cborHead(5, pairs.length), ...pairs.flat()]);
}
function cborHead(major, value) {
  const m = major << 5;
  if (value < 24) return Buffer.from([m | value]);
  if (value <= 0xff) return Buffer.from([m | 24, value]);
  if (value <= 0xffff) {
    const b = Buffer.alloc(3);
    b[0] = m | 25;
    b.writeUInt16BE(value, 1);
    return b;
  }
  const b = Buffer.alloc(5);
  b[0] = m | 26;
  b.writeUInt32BE(value, 1);
  return b;
}

export class SoftAuthenticator {
  constructor(rpId = "localhost", origin = "http://localhost:5173") {
    this.rpId = rpId;
    this.origin = origin;
    this.credentialId = randomBytes(32);
    this.counter = 0;
    const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    this.privateKey = privateKey;
    this.publicKey = publicKey;
  }

  /** COSE_Key for ES256 over P-256. */
  coseKey() {
    const raw = this.publicKey.export({ format: "der", type: "spki" });
    // The uncompressed point is the trailing 65 bytes of the SPKI encoding.
    const point = raw.subarray(raw.length - 65);
    const x = point.subarray(1, 33);
    const y = point.subarray(33, 65);
    // COSE_Key labels: 1 = kty, 3 = alg, -1 = crv, -2 = x, -3 = y.
    return cborMap([
      [cborUint(1), cborUint(2)], // kty: EC2
      [cborUint(3), cborNegative(-7)], // alg: ES256
      [cborNegative(-1), cborUint(1)], // crv: P-256
      [cborNegative(-2), cborBytes(x)],
      [cborNegative(-3), cborBytes(y)],
    ]);
  }

  authData({ attested }) {
    const rpIdHash = createHash("sha256").update(this.rpId).digest();
    // UP | UV, plus AT when attesting.
    const flags = Buffer.from([0x01 | 0x04 | (attested ? 0x40 : 0x00)]);
    const counter = Buffer.alloc(4);
    counter.writeUInt32BE(this.counter, 0);
    if (!attested) return Buffer.concat([rpIdHash, flags, counter]);

    const aaguid = Buffer.alloc(16);
    const idLen = Buffer.alloc(2);
    idLen.writeUInt16BE(this.credentialId.length, 0);
    return Buffer.concat([rpIdHash, flags, counter, aaguid, idLen, this.credentialId, this.coseKey()]);
  }

  clientData(type, challenge) {
    return Buffer.from(
      JSON.stringify({ type, challenge, origin: this.origin, crossOrigin: false }),
      "utf8",
    );
  }

  /** Produce a registration response for the given challenge. */
  register(challenge) {
    this.counter += 1;
    const clientDataJSON = this.clientData("webauthn.create", challenge);
    const authData = this.authData({ attested: true });
    const attestationObject = cborMap([
      [cborText("fmt"), cborText("none")],
      [cborText("attStmt"), cborMap([])],
      [cborText("authData"), cborBytes(authData)],
    ]);
    return {
      id: b64u(this.credentialId),
      rawId: b64u(this.credentialId),
      type: "public-key",
      clientExtensionResults: {},
      response: {
        clientDataJSON: b64u(clientDataJSON),
        attestationObject: b64u(attestationObject),
        transports: ["internal"],
      },
    };
  }

  /** Produce an assertion for the given challenge. */
  assert(challenge, { tamperSignature = false, counterOverride = null } = {}) {
    this.counter = counterOverride ?? this.counter + 1;
    const clientDataJSON = this.clientData("webauthn.get", challenge);
    const authData = this.authData({ attested: false });
    const clientDataHash = createHash("sha256").update(clientDataJSON).digest();
    const signer = createSign("SHA256");
    signer.update(Buffer.concat([authData, clientDataHash]));
    const signature = signer.sign(this.privateKey);
    if (tamperSignature) signature[signature.length - 1] ^= 0x01;
    return {
      id: b64u(this.credentialId),
      rawId: b64u(this.credentialId),
      type: "public-key",
      clientExtensionResults: {},
      response: {
        clientDataJSON: b64u(clientDataJSON),
        authenticatorData: b64u(authData),
        signature: b64u(signature),
        userHandle: null,
      },
    };
  }
}
