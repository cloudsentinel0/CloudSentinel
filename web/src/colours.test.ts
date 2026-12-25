import { expect, test } from "vitest";
import styles from "./styles.css?raw";

/** axe can't judge words on glass, so we calculate. The formula is the one of WCAG 2.2. */
const colour = (name: string) => styles.match(new RegExp(`--color-${name}: (#[0-9a-f]{6});`))?.[1] ?? "";
const parts = (hex: string) => [1, 3, 5].map((at) => Number.parseInt(hex.slice(at, at + 2), 16) / 255);
const light = (hex: string) => {
  const [r = 0, g = 0, b = 0] = parts(hex).map((v) =>
    v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4,
  );
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
};
const contrast = (one: string, other: string) => {
  const [low = 0, high = 0] = [light(one), light(other)].sort((a, b) => a - b);
  return (high + 0.05) / (low + 0.05);
};

test("knows black and white", () => expect(contrast("#000000", "#ffffff")).toBeCloseTo(21));

const plates = ["ink", "haze", "raise", "well", "control", "popup", "ember-plate", "ember-rest"];
const words = ["text", "soft", "muted", "ember", "ember-text", "apricot", "honey", "fern", "beam"];
test.each(plates.flatMap((plate) => words.map((word) => [word, plate] as const)))(
  "%s on %s",
  (word, plate) => {
    expect(contrast(colour(word), colour(plate))).toBeGreaterThanOrEqual(4.5);
  },
);

test("white on the violet button, also under the pointer", () => {
  expect(contrast("#ffffff", colour("violet"))).toBeGreaterThanOrEqual(4.5);
  expect(contrast("#ffffff", colour("violet-up"))).toBeGreaterThanOrEqual(4.5);
});
