// Compares the mockup's fix logic with the working model's answers for all 64 combinations.
import { readFileSync } from "node:fs";
import { FIXES, type FixId, look } from "../src/data.ts";
const truth = JSON.parse(readFileSync(new URL("./truth.json", import.meta.url), "utf8")) as Record<string, unknown>;
let bad = 0;
for (const [k, v] of Object.entries(truth)) {
  const set = new Set((k === "none" ? [] : k.split("+")) as FixId[]);
  const want = (v as string[]).map((r) => (r.startsWith("CUSTOMER") ? "customer" : r.includes("PUBLIC") ? "public" : "backups")).sort().join();
  const got = [...look(set).open].sort().join();
  if (want !== got) { bad++; console.log("differs", k, "model", want, "mockup", got); }
}
console.log(Object.keys(truth).length, "combinations,", bad, "differ;", FIXES.map((f) => `${f.ids.join("+")} closes ${3 - look(new Set(f.ids)).open.length}`).join(", "));
