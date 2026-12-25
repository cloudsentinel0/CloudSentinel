import { count, type Story } from "../../api/events";
import { few, many } from "../../parts/numbers";

const THINGS: Record<NonNullable<Story["things"]>[number]["kind"], [string, string]> = {
  server: ["server", "servers"],
  role: ["role", "roles"],
  bucket: ["bucket", "buckets"],
  load_balancer: ["load balancer", "load balancers"],
  network: ["network", "networks"],
};

export function title({ end, answers, ...story }: Story): string {
  if (!end) return "Following the connections";
  if (end.kind === "failed") return "The scan failed";
  if (end.kind === "stopped")
    return end.problem ? "This result is not complete" : "Stopped. This result is not complete";
  if (!answers.size) return "Done"; // an old scan, only its end is left
  const { read, missed } = count({ end, answers, ...story });
  return missed
    ? `Done. We read ${many(read, "setting")} and missed ${few(missed)}`
    : `Done. We read all ${many(read, "setting")} we asked for`;
}

/** Only what was seen. While it runs, "no servers" means "not so far". */
export function found({ things, more, region, end }: Story): string | null {
  if (!things) return null;
  if (more) return `Found ${many(things.length + more, "thing")}${end ? "" : " so far"}.`;
  const parts = Object.entries(THINGS).flatMap(([kind, [one, many_]]) => {
    const n = things.filter((thing) => thing.kind === kind).length;
    return n ? [many(n, one, many_)] : [];
  });
  const seen = parts.length ? `Found ${listed(parts)}${end ? "" : " so far"}.` : "";
  if (things.some((thing) => thing.kind === "server")) return seen;
  return `${end ? `We saw no servers in ${region}.` : `No servers in ${region} so far.`} ${seen}`.trim();
}

const listed = (parts: string[]) =>
  parts.length < 2 ? parts.join("") : `${parts.slice(0, -1).join(", ")} and ${parts.at(-1)}`;
