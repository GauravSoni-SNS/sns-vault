import { describe, expect, it } from "vitest";
import { base32Decode, base32Encode, codeAt, matchStep, otpauthUri } from "../src/vault/totp";
import {
  ALG_ES256,
  b64uEncode,
  derToRaw,
  type Registered,
  verifyAssertion,
  verifyRegistration,
} from "../src/vault/webauthn-verify";

// ------------------------------------------------------------------ TOTP

describe("authenticator codes (RFC 6238)", () => {
  // RFC 6238 Appendix B, SHA-1, secret "12345678901234567890". The RFC gives
  // eight digits; six-digit codes are their last six.
  const secret = new TextEncoder().encode("12345678901234567890");
  const vectors: Array<[number, string]> = [
    [59, "287082"],
    [1111111109, "081804"],
    [1111111111, "050471"],
    [1234567890, "005924"],
    [2000000000, "279037"],
  ];

  for (const [t, code] of vectors) {
    it(`matches the RFC at T=${t}`, async () => {
      expect(await codeAt(secret, Math.floor(t / 30))).toBe(code);
    });
  }

  it("accepts the code one step either side, and nothing further", async () => {
    const now = 1111111111 * 1000;
    const step = Math.floor(now / 30000);
    expect(await matchStep(secret, await codeAt(secret, step - 1), now)).toBe(step - 1);
    expect(await matchStep(secret, await codeAt(secret, step + 1), now)).toBe(step + 1);
    expect(await matchStep(secret, await codeAt(secret, step + 2), now)).toBeNull();
    expect(await matchStep(secret, "12345", now)).toBeNull();
    expect(await matchStep(secret, "abcdef", now)).toBeNull();
  });

  it("round-trips base32 and builds an authenticator link", () => {
    const bytes = crypto.getRandomValues(new Uint8Array(20));
    expect(base32Decode(base32Encode(bytes))).toEqual(bytes);
    expect(base32Encode(new TextEncoder().encode("Hello!"))).toBe("JBSWY3DPEE");
    const uri = otpauthUri(bytes, "Laptop");
    expect(uri.startsWith("otpauth://totp/SNS%20Vault%3ALaptop?")).toBe(true);
    expect(uri).toContain("issuer=SNS+Vault");
    expect(uri).toContain("digits=6");
  });
});

// --------------------------------------------------------------- WebAuthn

const ORIGIN = "https://vault.example.test";
const RP_ID = "vault.example.test";

/** A software authenticator, to drive the verifier the way a real one would. */
async function softwareAuthenticator() {
  const keys = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const spki = new Uint8Array(await crypto.subtle.exportKey("spki", keys.publicKey));
  const credentialId = b64uEncode(crypto.getRandomValues(new Uint8Array(32)));
  let counter = 0;

  async function authData(flags: number, rpId = RP_ID): Promise<Uint8Array> {
    const out = new Uint8Array(37);
    out.set(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(rpId))), 0);
    out[32] = flags;
    counter++;
    new DataView(out.buffer).setUint32(33, counter);
    return out;
  }

  function clientData(type: string, challenge: string, origin = ORIGIN): Uint8Array {
    return new TextEncoder().encode(JSON.stringify({ type, challenge, origin, crossOrigin: false }));
  }

  return {
    async register(challenge: string, flags = 0x05) {
      return {
        credentialId,
        clientDataJSON: b64uEncode(clientData("webauthn.create", challenge)),
        authenticatorData: b64uEncode(await authData(flags)),
        publicKey: b64uEncode(spki),
        alg: ALG_ES256,
      };
    },
    async assert(challenge: string, opts: { flags?: number; origin?: string; rpId?: string; tamper?: boolean } = {}) {
      const ad = await authData(opts.flags ?? 0x05, opts.rpId);
      const cd = clientData("webauthn.get", challenge, opts.origin);
      const signed = new Uint8Array(ad.length + 32);
      signed.set(ad);
      signed.set(new Uint8Array(await crypto.subtle.digest("SHA-256", cd)), ad.length);
      const raw = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, keys.privateKey, signed));
      if (opts.tamper) raw[5]! ^= 1;
      return {
        credentialId,
        clientDataJSON: b64uEncode(cd),
        authenticatorData: b64uEncode(ad),
        signature: b64uEncode(rawToDer(raw)),
      };
    },
  };
}

function rawToDer(raw: Uint8Array): Uint8Array {
  const int = (b: Uint8Array) => {
    let i = 0;
    while (i < b.length - 1 && b[i] === 0) i++;
    let v = b.subarray(i);
    if (v[0]! & 0x80) v = Uint8Array.from([0, ...v]);
    return Uint8Array.from([0x02, v.length, ...v]);
  };
  const r = int(raw.subarray(0, 32));
  const s = int(raw.subarray(32));
  return Uint8Array.from([0x30, r.length + s.length, ...r, ...s]);
}

describe("face / fingerprint verification", () => {
  const expected = (challenge: string) => ({ challenge, origin: ORIGIN, rpId: RP_ID });

  it("accepts a real registration and confirmation, and moves the counter", async () => {
    const auth = await softwareAuthenticator();
    const reg = await verifyRegistration(await auth.register("c1"), expected("c1"));
    const count = await verifyAssertion(await auth.assert("c2"), reg, expected("c2"));
    expect(count).toBeGreaterThan(reg.signCount);
  });

  it("refuses a registration without user verification (a tap is not a face)", async () => {
    const auth = await softwareAuthenticator();
    await expect(verifyRegistration(await auth.register("c1", 0x01), expected("c1"))).rejects.toThrow(/face, fingerprint or PIN/);
  });

  it("refuses an old challenge, another site, another origin and a bad signature", async () => {
    const auth = await softwareAuthenticator();
    const reg: Registered = await verifyRegistration(await auth.register("c1"), expected("c1"));
    await expect(verifyAssertion(await auth.assert("stale"), reg, expected("fresh"))).rejects.toThrow(/old request/);
    await expect(verifyAssertion(await auth.assert("c3", { rpId: "evil.test" }), reg, expected("c3"))).rejects.toThrow(/different site/);
    await expect(verifyAssertion(await auth.assert("c4", { origin: "https://evil.test" }), reg, expected("c4"))).rejects.toThrow(/did not come from this vault/);
    await expect(verifyAssertion(await auth.assert("c5", { tamper: true }), reg, expected("c5"))).rejects.toThrow(/did not verify/);
    await expect(verifyAssertion(await auth.assert("c6", { flags: 0x01 }), reg, expected("c6"))).rejects.toThrow(/face, fingerprint or PIN/);
  });

  it("refuses a counter that goes backwards (a cloned key)", async () => {
    const auth = await softwareAuthenticator();
    const reg = await verifyRegistration(await auth.register("c1"), expected("c1"));
    const ahead = { ...reg, signCount: 1_000 };
    await expect(verifyAssertion(await auth.assert("c2"), ahead, expected("c2"))).rejects.toThrow(/copied/);
  });

  it("refuses an assertion from a different credential", async () => {
    const a = await softwareAuthenticator();
    const b = await softwareAuthenticator();
    const reg = await verifyRegistration(await a.register("c1"), expected("c1"));
    await expect(verifyAssertion(await b.assert("c2"), reg, expected("c2"))).rejects.toThrow(/not the one set up/);
  });

  it("converts DER signatures with and without leading zeros", () => {
    const raw = new Uint8Array(64).fill(0x7f);
    raw[0] = 0x00;
    raw[32] = 0x80;
    expect(derToRaw(rawToDer(raw), 32)).toEqual(raw);
  });
});
