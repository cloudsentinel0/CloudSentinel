import { expect, test } from "vitest";
import { short, visible } from "./names";

test("short names stay, long ones keep both ends", () => {
  expect(short("acme-lab")).toBe("acme-lab");
  expect(short("a".repeat(33))).toBe("a".repeat(33));
  expect(short(`acme-production-${"x".repeat(200)}-eu-west-1`)).toBe("acme-production-xxxxxx…-eu-west-1");
});

test("a letter made of several signs is never cut in half", () => {
  expect(short("👩‍👩‍👧".repeat(40))).not.toContain("�");
  expect(short("é".repeat(40))).toBe(`${"é".repeat(22)}…${"é".repeat(10)}`);
});

test("signs that hide or turn text around are written out", () => {
  expect(visible("acme\u202Egnp.exe")).toBe("acme[U+202E]gnp.exe");
  expect(visible("a\u0000b\nc\u2028d")).toBe("a[U+0000]b[U+000A]c[U+2028]d");
  expect(visible("<img src=x>")).toBe("<img src=x>");
});
