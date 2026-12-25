import { expect, test } from "vitest";
import { ago, moment, old } from "./when";

const NOW = Date.parse("2026-12-25T12:00:00Z");
const before = (minutes: number) => new Date(NOW - minutes * 60_000).toISOString();

test("how long ago", () => {
  const found = [-3, 0.9, 1, 59.9, 60, 1439, 1440, 4320].map((minutes) => ago(before(minutes), NOW));
  expect(found).toEqual([
    "just now",
    "just now",
    "1 minute ago",
    "59 minutes ago",
    "1 hour ago",
    "23 hours ago",
    "1 day ago",
    "3 days ago",
  ]);
  expect([old(before(1439), NOW), old(before(1440), NOW)]).toEqual([false, true]);
});

test("the day and the time, with the year only if it is another one", () => {
  expect(moment("2026-12-23T14:05:00Z", NOW, "UTC")).toBe("23 December, 14:05");
  expect(moment("2025-12-31T23:30:00Z", NOW, "UTC")).toBe("31 December 2025, 23:30");
  expect(moment("2025-12-31T23:30:00Z", NOW, "Asia/Tokyo")).toBe("1 January, 08:30");
});
