import { describe, expect, it } from "vitest";
import { canFill, decideSave, lookalikeOf, neverKey, siteOf, titleFor } from "../src/vault/logins";

describe("siteOf", () => {
  it("groups subdomains under the registrable domain", () => {
    expect(siteOf("https://accounts.google.com/signin")?.site).toBe("google.com");
    expect(siteOf("https://mail.google.com")?.site).toBe("google.com");
  });
  it("knows two-label country endings", () => {
    expect(siteOf("https://netbanking.hdfcbank.co.in/login")?.site).toBe("hdfcbank.co.in");
    expect(siteOf("https://www.gov.uk")?.site).toBe("www.gov.uk");
    expect(siteOf("https://shop.example.co.uk")?.site).toBe("example.co.uk");
  });
  it("uses the full public suffix list (endings a short list missed)", () => {
    expect(siteOf("https://bank.com.vn/login")?.site).toBe("bank.com.vn");
    expect(siteOf("https://evil.com.vn")?.site).toBe("evil.com.vn");
    expect(siteOf("https://shop.com.ph")?.site).toBe("shop.com.ph");
    expect(siteOf("https://a.net.pk")?.site).not.toBe(siteOf("https://b.net.pk")?.site);
    expect(siteOf("https://mine.readthedocs.io")?.site).toBe("mine.readthedocs.io");
    expect(siteOf("https://x.surge.sh")?.site).not.toBe(siteOf("https://y.surge.sh")?.site);
    expect(canFill("https://bank.com.vn", "https://evil.com.vn")).toBe(false);
  });

  it("treats each hosted customer as its own site", () => {
    expect(siteOf("https://alice.github.io")?.site).toBe("alice.github.io");
    expect(siteOf("https://bob.github.io")?.site).not.toBe(siteOf("https://alice.github.io")?.site);
    expect(siteOf("https://bucket.s3.amazonaws.com")?.site).toBe("bucket.s3.amazonaws.com");
  });
  it("is not fooled by a real name used as a subdomain", () => {
    expect(siteOf("https://google.com.evil.io")?.site).toBe("evil.io");
  });
  it("accepts a bare domain and rejects non-web addresses", () => {
    expect(siteOf("github.com")?.site).toBe("github.com");
    expect(siteOf("ftp://example.com")).toBeNull();
    expect(siteOf("javascript:alert(1)")).toBeNull();
    expect(siteOf("")).toBeNull();
  });
  it("keeps IPs and localhost whole", () => {
    expect(siteOf("http://192.168.1.1/admin")?.site).toBe("192.168.1.1");
    expect(siteOf("http://localhost:3000")?.site).toBe("localhost");
  });
  it("makes a readable title", () => {
    expect(titleFor(siteOf("https://accounts.google.com")!)).toBe("Google");
  });
});

describe("canFill", () => {
  it("fills on the same site, any subdomain", () => {
    expect(canFill("https://accounts.google.com", "https://mail.google.com/x")).toBe(true);
  });
  it("never fills on another site", () => {
    expect(canFill("https://google.com", "https://google.com.evil.io")).toBe(false);
    expect(canFill("https://alice.github.io", "https://bob.github.io")).toBe(false);
  });
  it("never downgrades https to http", () => {
    expect(canFill("https://example.com", "http://example.com")).toBe(false);
    expect(canFill("http://example.com", "https://example.com")).toBe(true);
  });
});

describe("decideSave", () => {
  const saved = [{ id: "a", url: "https://github.com", username: "Riya", password: "old-pass" }];
  const none = new Set<string>();

  it("asks to save a new login", () => {
    expect(decideSave({ url: "https://gitlab.com", username: "riya", password: "x" }, saved, none)).toEqual({
      kind: "save",
      title: "Gitlab",
    });
  });
  it("asks to update a changed password (username case ignored)", () => {
    expect(decideSave({ url: "https://github.com/login", username: "riya", password: "new-pass" }, saved, none)).toEqual({
      kind: "update",
      id: "a",
    });
  });
  it("says nothing when the login is already saved", () => {
    expect(decideSave({ url: "https://www.github.com", username: " RIYA ", password: "old-pass" }, saved, none).kind).toBe("none");
  });
  it("asks to save a second account on the same site", () => {
    expect(decideSave({ url: "https://github.com", username: "work", password: "p" }, saved, none).kind).toBe("save");
  });
  it("respects never-ask and ignores empty passwords and non-web pages", () => {
    expect(decideSave({ url: "https://github.com", username: "x", password: "p" }, saved, new Set(["github.com"]))).toEqual({
      kind: "none",
      reason: "never",
    });
    expect(decideSave({ url: "https://a.com", username: "x", password: "" }, saved, none)).toEqual({ kind: "none", reason: "no-password" });
    expect(decideSave({ url: "chrome://settings", username: "x", password: "p" }, saved, none)).toEqual({
      kind: "none",
      reason: "not-a-website",
    });
  });
});

describe("lookalikeOf", () => {
  const mine = ["https://www.paypal.com", "https://www.microsoft.com", "https://amazon.in"];
  it("catches swapped characters", () => {
    expect(lookalikeOf("https://paypa1.com/login", mine)).toBe("paypal.com");
    expect(lookalikeOf("https://rnicrosoft.com", mine)).toBe("microsoft.com");
  });
  it("catches one-letter typos of longer names", () => {
    expect(lookalikeOf("https://amazom.in", mine)).toBe("amazon.in");
  });
  it("leaves the real site and same-name endings alone", () => {
    expect(lookalikeOf("https://paypal.com", mine)).toBeNull();
    expect(lookalikeOf("https://paypal.co.in", mine)).toBeNull();
    expect(lookalikeOf("https://github.com", mine)).toBeNull();
  });
});

describe("neverKey", () => {
  it("is stable per device and differs across devices and sites", async () => {
    const a = new Uint8Array(32).fill(1);
    const b = new Uint8Array(32).fill(2);
    const k1 = await neverKey("github.com", a);
    expect(await neverKey("github.com", a)).toBe(k1);
    expect(await neverKey("github.com", b)).not.toBe(k1);
    expect(await neverKey("gitlab.com", a)).not.toBe(k1);
    expect(k1).toMatch(/^[0-9a-f]{64}$/);
    expect(k1).not.toContain("github");
  });
});
