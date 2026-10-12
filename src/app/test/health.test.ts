import { describe, expect, it } from "vitest";
import { checkHealth, strengthOf } from "../src/vault/health";

describe("strengthOf", () => {
  it("flags the usual weak passwords with a reason", () => {
    expect(strengthOf("password123")).toMatchObject({ strength: "weak", reason: expect.stringMatching(/common/) });
    expect(strengthOf("India@123")).toMatchObject({ strength: "weak" });
    expect(strengthOf("aaaaaaaaaaaa")).toMatchObject({ strength: "weak", reason: expect.stringMatching(/repeats/) });
    expect(strengthOf("abcdefgh")).toMatchObject({ strength: "weak", reason: expect.stringMatching(/sequence/) });
    expect(strengthOf("98213345")).toMatchObject({ strength: "weak", reason: expect.stringMatching(/numbers/) });
    expect(strengthOf("Tr0ub4!")).toMatchObject({ strength: "weak", reason: expect.stringMatching(/7 characters/) });
    expect(strengthOf("")).toMatchObject({ strength: "weak" });
  });
  it("accepts long or varied passwords", () => {
    expect(strengthOf("copper lantern oak river").strength).toBe("strong");
    expect(strengthOf("kT9#vq2LmX!p").strength).toBe("strong");
    expect(strengthOf("averylongpasswordindeed").strength).toBe("strong");
    expect(strengthOf("mangotree42").strength).toBe("ok");
  });
});

describe("checkHealth", () => {
  it("finds weak and reused passwords without returning any password", () => {
    const r = checkHealth([
      { id: "1", title: "Mail", password: "same-long-password-1" },
      { id: "2", title: "Bank", password: "same-long-password-1" },
      { id: "3", title: "Shop", password: "123456" },
      { id: "4", title: "Work", password: "copper lantern oak river" },
    ]);
    expect(r.checked).toBe(4);
    expect(r.weak).toEqual([{ id: "3", title: "Shop", reason: expect.any(String) }]);
    expect(r.reused).toEqual([{ ids: ["1", "2"], titles: ["Mail", "Bank"] }]);
    expect(JSON.stringify(r)).not.toMatch(/same-long-password|123456|copper/);
  });
});
