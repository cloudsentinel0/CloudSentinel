const WORDS = [
  "none",
  "one",
  "two",
  "three",
  "four",
  "five",
  "six",
  "seven",
  "eight",
  "nine",
  "ten",
  "eleven",
  "twelve",
];

const digits = (n: number) => n.toLocaleString("en-US");

/** Up to twelve as a word. */
export const few = (n: number) => WORDS[n] ?? digits(n);

/** "1 call", "2,300 calls" */
export const many = (n: number, one: string, more = `${one}s`) => `${digits(n)} ${n === 1 ? one : more}`;
