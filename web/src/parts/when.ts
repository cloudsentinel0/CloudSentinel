const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

const some = (n: number, what: string) => `${n} ${what}${n === 1 ? "" : "s"} ago`;

/** "12 minutes ago". The clocks of two programs can differ a little: never "in 3 minutes". */
export function ago(then: string, now: number): string {
  const past = now - Date.parse(then);
  if (past < MINUTE) return "just now";
  if (past < HOUR) return some(Math.floor(past / MINUTE), "minute");
  if (past < DAY) return some(Math.floor(past / HOUR), "hour");
  return some(Math.floor(past / DAY), "day");
}

export const old = (then: string, now: number) => now - Date.parse(then) >= DAY;

/** "23 December, 14:05", in the time of this computer. With the year if it is another one. */
export function moment(then: string, now: number, timeZone?: string): string {
  const at = new Date(then);
  const zone = timeZone ? { timeZone } : {};
  const year = (date: Date) => date.toLocaleDateString("en-GB", { year: "numeric", ...zone });
  const day = at.toLocaleDateString("en-GB", {
    day: "numeric",
    month: "long",
    ...(year(at) !== year(new Date(now)) && { year: "numeric" }),
    ...zone,
  });
  return `${day}, ${at.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", ...zone })}`;
}
