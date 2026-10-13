import { describe, expect, it } from "vitest";
import { lengthFor, strongPassword } from "../src/vault/strongPassword";
import { strengthOf } from "../src/vault/health";

describe("strongPassword", () => {
  it("has every kind of character and the asked length", () => {
    for (let i = 0; i < 200; i++) {
      const p = strongPassword();
      expect(p).toHaveLength(20);
      expect(p).toMatch(/[a-z]/);
      expect(p).toMatch(/[A-Z]/);
      expect(p).toMatch(/\d/);
      expect(p).toMatch(/[^A-Za-z0-9]/);
      expect(p).not.toMatch(/[lIO01]/);
    }
  });
  it("respects limits", () => {
    expect(strongPassword(8)).toHaveLength(12);
    expect(strongPassword(500)).toHaveLength(64);
    expect(lengthFor(0)).toBe(20);
    expect(lengthFor(16)).toBe(16);
    expect(lengthFor(128)).toBe(20);
  });
  it("is never the same twice and always passes the password check", () => {
    const seen = new Set(Array.from({ length: 500 }, () => strongPassword()));
    expect(seen.size).toBe(500);
    for (const p of [...seen].slice(0, 50)) expect(strengthOf(p).strength).toBe("strong");
  });
  it("spreads characters evenly (no modulo bias)", () => {
    const counts = new Map<string, number>();
    for (let i = 0; i < 2000; i++) for (const c of strongPassword(32)) counts.set(c, (counts.get(c) ?? 0) + 1);
    const values = [...counts.values()];
    // 70 characters, ~64k draws: each should be within ±25% of the mean.
    const mean = values.reduce((a, b) => a + b, 0) / values.length;
    expect(Math.min(...values)).toBeGreaterThan(mean * 0.75);
    expect(Math.max(...values)).toBeLessThan(mean * 1.25);
  });
});
