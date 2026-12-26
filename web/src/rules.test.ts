import { expect, test } from "vitest";

/** Every file of ours as text. */
const all = import.meta.glob<string>("./**/*.{ts,tsx,css}", {
  query: "?raw",
  import: "default",
  eager: true,
});
const ours = Object.entries(all).filter(
  ([file]) => !file.endsWith("types.ts") && !/\.test\.tsx?$/.test(file),
);
const code = ours.filter(([file]) => !file.endsWith(".css"));

test("finds the files", () => {
  expect(ours.map(([file]) => file)).toEqual(expect.arrayContaining(["./main.tsx", "./styles.css"]));
  expect(ours.filter(([, text]) => text.length < 20)).toEqual([]); // an empty text would pass every rule
});

test.each(code)("%s: no colour of its own", (_, text) => {
  expect(text.match(/#[0-9a-f]{3,8}\b|\b(?:rgba?|hsla?|oklch|oklab|color-mix)\(/gi)).toBeNull();
  // Tailwind's own colours aren't ours
  expect(
    text.match(/-(?:slate|gray|zinc|red|orange|amber|yellow|green|blue|indigo|purple|pink)-\d+/g),
  ).toBeNull();
});

test.each(code)("%s: never promises what we can't know", (_, text) => {
  expect(text.match(/\b(?:safe|secure|unused)\b/gi)).toBeNull();
});

test.each(ours)("%s: nothing from outside, and nothing kept in the browser", (_, text) => {
  expect(text.match(/https?:\/\/|localStorage|sessionStorage|indexedDB|serviceWorker/g)).toBeNull();
});

test.each(code)("%s: imports only what it may", (file, text) => {
  const [, folder] = file.split("/");
  if (folder !== "parts" && folder !== "api") return;
  const from = [...text.matchAll(/from "(\.[^"]+)"/g)].map((found) => found[1]);
  expect(from.filter((path) => !path?.startsWith("./"))).toEqual([]); // both stand on their own
});

test.each(code.filter(([file]) => file.startsWith("./map/")))("%s: the map knows no screen", (_, text) => {
  expect(text.match(/from "\.\.\/screens/)).toBeNull();
});
