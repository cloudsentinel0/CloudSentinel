const START = 22;
const END = 10;

/** Names come from strangers. Signs that can't be seen, or that turn the text around, are written out. */
export const visible = (name: string) =>
  name.replace(
    /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu,
    (sign) => `[U+${(sign.codePointAt(0) ?? 0).toString(16).toUpperCase().padStart(4, "0")}]`,
  );

/** Both ends of a long name say more than its beginning alone. Counts what a person sees as one letter. */
export function short(name: string): string {
  const letters = [...new Intl.Segmenter().segment(visible(name))].map((one) => one.segment);
  if (letters.length <= START + END + 1) return letters.join("");
  return `${letters.slice(0, START).join("")}…${letters.slice(-END).join("")}`;
}
