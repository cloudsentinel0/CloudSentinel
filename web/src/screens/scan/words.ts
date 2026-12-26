import { count, type Story } from "../../api/events";
import { KINDS } from "../../map/words";
import { many } from "../../parts/numbers";
import { summary } from "../words";

export function title({ end, answers, ...story }: Story): string {
  if (!end) return "Following the connections";
  if (end.kind === "failed") return "The scan failed";
  if (end.kind === "stopped")
    return end.problem ? "This result is not complete" : "Stopped. This result is not complete";
  if (!answers.size) return "Done"; // an old scan, only its end is left
  const { read, missed } = count({ end, answers, ...story });
  return `Done. ${summary(read, missed)}`;
}

/** Only what was seen. While it runs, "no servers" means "not so far". */
export function found({ seen, region, end }: Story): string | null {
  if (!seen) return null;
  const parts = ORDER.flatMap((kind) => {
    const [, one, more] = KINDS[kind];
    return seen[kind] ? [many(seen[kind], one, more)] : [];
  });
  const all = parts.length ? `Found ${listed(parts)}${end ? "" : " so far"}.` : "";
  if (seen.server) return all;
  return `${end ? `We saw no servers in ${region}.` : `No servers in ${region} so far.`} ${all}`.trim();
}

const ORDER = ["server", "role", "bucket", "load_balancer", "network"] as const;
const listed = (parts: string[]) =>
  parts.length < 2 ? parts.join("") : `${parts.slice(0, -1).join(", ")} and ${parts.at(-1)}`;
