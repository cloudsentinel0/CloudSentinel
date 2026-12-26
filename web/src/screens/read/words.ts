import type { Coverage, Scan } from "../../api/queries";
import { few } from "../../parts/numbers";
import { summary } from "../words";

const sum = (numbers: number[]) => numbers.reduce((all, one) => all + one, 0);
const calls = (n: number) => `${few(n)} ${n === 1 ? "call" : "calls"}`;
const capital = (text: string) => text.charAt(0).toUpperCase() + text.slice(1);

const answered = ({ calls: lines }: Coverage) => sum(lines.map((line) => line.answered));

/** Then single permissions don't help. This sign-in was not made for reading. */
export const almostNothing = (coverage: Coverage) =>
  sum(coverage.not_read.filter((gap) => gap.refused).map((gap) => gap.count)) > 4 * answered(coverage);

export function headline(coverage: Coverage): string {
  if (almostNothing(coverage)) return "AWS refused almost everything";
  return summary(answered(coverage), sum(coverage.calls.map((line) => line.missed)));
}

export function missedHow({ not_read }: Coverage): string | null {
  const refused = sum(not_read.filter((gap) => gap.refused).map((gap) => gap.count));
  const other = sum(not_read.filter((gap) => !gap.refused).map((gap) => gap.count));
  if (!refused && !other) return null;
  const said = !refused
    ? `${capital(calls(other))} brought no full answer.`
    : other
      ? `AWS refused ${calls(refused)}, and ${few(other)} brought no full answer.`
      : `AWS refused ${calls(refused)}.`;
  return `${said} Nothing we missed is counted as fine: each gap is listed here.`;
}

/** Why what stands here isn't all. */
export const UNFINISHED: Record<Scan["status"], string | null> = {
  done: null,
  running: "A scan is running. This is what came back so far.",
  partial: "This scan is not complete, because the sign-in ended.",
  stopped: "This scan was stopped early, so it is not complete.",
  interrupted: "This scan was cut off when the app was closed, so it is not complete.",
  failed: "The newest scan failed, so this may not be complete.",
};

/** One policy with everything that is missing, ready to paste into AWS. */
export const policy = (permissions: string[]) =>
  JSON.stringify(
    { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: permissions, Resource: "*" }] },
    null,
    2,
  );
