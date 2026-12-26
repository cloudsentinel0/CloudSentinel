import type { components } from "../api/types";

type Kind = components["schemas"]["SeenThing"]["kind"];

/** As a label, one of them in a sentence, several of them. */
export const KINDS: Record<Kind, [label: string, one: string, more: string]> = {
  server: ["Server", "server", "servers"],
  role: ["Role", "role", "roles"],
  bucket: ["Bucket", "bucket", "buckets"],
  load_balancer: ["Load balancer", "load balancer", "load balancers"],
  network: ["Network", "network", "networks"],
};
