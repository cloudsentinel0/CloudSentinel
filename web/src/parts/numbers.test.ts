import { expect, test } from "vitest";
import { few, many } from "./numbers";

test("small numbers are words, big ones get a comma", () => {
  expect([0, 1, 12, 13, 2300].map(few)).toEqual(["none", "one", "twelve", "13", "2,300"]);
  expect([many(1, "call"), many(0, "call"), many(2300, "call")]).toEqual([
    "1 call",
    "0 calls",
    "2,300 calls",
  ]);
});
