import { describe, expect, it } from "vitest";
import { ImportError, parseCsv, planImport } from "../src/vault/importCsv";

// Synthetic exports in each manager's column layout. Test data only.
const CHROME = `name,url,username,password,note
github.com,https://github.com/login,riya,p1,
accounts.google.com,https://accounts.google.com/,riya@example.com,"p,2 ""q""",work
"Bank, India",https://netbanking.examplebank.co.in/,riya01,p3,"line one
line two"
`;

describe("parseCsv", () => {
  it("handles quotes, commas and newlines inside fields", () => {
    const rows = parseCsv(CHROME);
    expect(rows).toHaveLength(4);
    expect(rows[2]![3]).toBe('p,2 "q"');
    expect(rows[3]![0]).toBe("Bank, India");
    expect(rows[3]![4]).toBe("line one\nline two");
  });
  it("handles CRLF and a byte-order mark", () => {
    expect(parseCsv("﻿a,b\r\n1,2\r\n")).toEqual([["a", "b"], ["1", "2"]]);
  });
});

describe("planImport", () => {
  it("reads a Chrome export", () => {
    const plan = planImport(CHROME, []);
    expect(plan.source).toBe("Chrome / Edge");
    expect(plan.toAdd).toHaveLength(3);
    expect(plan.toAdd[1]).toMatchObject({ username: "riya@example.com", password: 'p,2 "q"', notes: "work" });
  });

  it("skips logins the vault already has (same site, same username)", () => {
    const plan = planImport(CHROME, [{ url: "https://www.github.com", username: "RIYA" }]);
    expect(plan.alreadySaved).toBe(1);
    expect(plan.toAdd).toHaveLength(2);
  });

  it("keeps a login once when the file lists it twice", () => {
    const twice = `name,url,username,password,note\na,https://a.com,u,p,\na,https://login.a.com,u,p,\n`;
    const plan = planImport(twice, []);
    expect(plan.toAdd).toHaveLength(1);
    expect(plan.duplicates).toBe(1);
  });

  it("keeps two logins on one site when their passwords differ", () => {
    const two = `name,url,username,password,note\nm,https://mail.corp.com,u,p1,\nh,https://hr.corp.com,u,p2,\n`;
    expect(planImport(two, []).toAdd).toHaveLength(2);
  });

  it("reads Firefox and Bitwarden exports, skipping rows with no password", () => {
    const ff = `"url","username","password","httpRealm","formActionOrigin","guid"\n"https://x.com","me","pw","","",""\n`;
    expect(planImport(ff, [])).toMatchObject({ source: "Firefox", toAdd: [{ url: "https://x.com", username: "me", title: "X" }] });
    const bw = `folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp
,,login,Mail,,,0,https://mail.example.com,me,pw,
,,note,Secret note,hello,,0,,,,
`;
    expect(planImport(bw, [])).toMatchObject({ source: "Bitwarden", toAdd: [{ title: "Mail" }], skipped: 1 });
  });

  it("refuses a file that isn't a password export", () => {
    expect(() => planImport("a,b\n1,2\n", [])).toThrow(ImportError);
    expect(() => planImport("", [])).toThrow(ImportError);
  });
});
