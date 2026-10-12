import { describe, expect, it } from "vitest";
import { friendly } from "../src/vault/friendly";
import { PRESENCE_REQUIRED } from "../src/vault/protocol";
import { localVersusRemote } from "../src/vault/sync";

// F-0011 / F-0031: the rule that decides whether a pulled copy may replace the
// local one. Found by a browser drill; tested here so it cannot quietly regress.
describe("sync: local versus remote", () => {
  const v = (revision: number, generation = 1) => ({ revision, generation });

  it("takes a newer remote copy", () => {
    expect(localVersusRemote(v(2), v(3), false)).toBe("take-remote");
    expect(localVersusRemote(null, v(1), false)).toBe("take-remote");
  });

  it("never lets an older remote copy replace a newer local one (F-0011)", () => {
    expect(localVersusRemote(v(3), v(2), true)).toBe("kept-local");
    expect(localVersusRemote(v(3), v(2), false)).toBe("kept-local");
  });

  it("treats this device's own echo as the same object", () => {
    expect(localVersusRemote(v(2), v(2), false)).toBe("same");
  });

  it("lets the server's copy win when both sides changed from the same base", () => {
    expect(localVersusRemote(v(2), v(2), true)).toBe("take-remote");
  });

  it("orders a rotation's rewrite after the copy it replaces (F-0031)", () => {
    expect(localVersusRemote(v(6, 1), v(6, 2), false)).toBe("take-remote");
    expect(localVersusRemote(v(6, 2), v(6, 1), true)).toBe("kept-local");
  });
});

describe("errors in plain words", () => {
  it("passes screen sentinels through untouched", () => {
    expect(friendly(PRESENCE_REQUIRED)).toBe(PRESENCE_REQUIRED);
    expect(friendly("SINGLE_GUARDIAN")).toBe("SINGLE_GUARDIAN");
  });

  it("explains the common failures", () => {
    expect(friendly("wrong passphrase")).toMatch(/not your main password/);
    expect(friendly("wrong passphrase — 4 failed attempts, wait 30s")).toMatch(/wait 30 seconds/);
    expect(friendly("vault integrity check V5 failed")).toMatch(/safety check \(V5\)/);
    expect(friendly("cannot reach the server")).toMatch(/internet connection/);
  });

  it("turns any other message into a sentence", () => {
    expect(friendly("document not found")).toBe("Document not found.");
    expect(friendly("")).toMatch(/Something went wrong/);
  });
});
