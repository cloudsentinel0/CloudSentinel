/** Made-up account. The server page is the test lab, and its numbers come from the working model in docs/redesign/reference. */
export type FixId = "p22" | "p8080" | "p3306" | "public" | "customer" | "backupsrole" | "imds";
export type State = "path" | "open" | "possible" | "closed" | "quiet";

export const SERVER = { name: "acme-payments-api-prod", id: "i-0a1b2c3d4e5f60001", address: "203.0.113.10", role: "acme-payments-api-prod-role" };

export type PathId = "customer" | "public" | "backups";
export const PATHS: { id: PathId; title: string; say: string; severity: "Critical" | "High"; assumes: boolean; through: boolean }[] = [
  { id: "customer", title: "Through the server to customer records", say: "Internet, server, role, bucket. Holds if someone finds a way to log in to the server.", severity: "Critical", assumes: true, through: true },
  { id: "public", title: "Straight to the payment backups", say: "The bucket is open to everyone. No server needed, nothing assumed.", severity: "Critical", assumes: false, through: false },
  { id: "backups", title: "Through the server to the payment backups", say: "The same way in as the first one. The role can read this bucket too.", severity: "Critical", assumes: true, through: true },
];

/** Same answers as the working model for all 64 combinations (checked in truth.test). */
export function look(fixed: ReadonlySet<FixId>) {
  const door = { p22: !fixed.has("p22"), p8080: !fixed.has("p8080"), p3306: !fixed.has("p3306") };
  const inside = door.p22 || door.p8080 || door.p3306;
  const isPublic = !fixed.has("public");
  const customer = inside && !fixed.has("customer");
  const backups = inside && (!fixed.has("backupsrole") || isPublic);
  const open: PathId[] = [];
  if (customer) open.push("customer");
  if (isPublic) open.push("public");
  if (backups) open.push("backups");
  return { door, inside, isPublic, customer, backups, open };
}

export const FIXES: { ids: FixId[]; title: string; note: string; kind: "Stops it now" | "Fixes the cause" | "Lowers the risk" }[] = [
  { ids: ["p22"], title: "Close port 22 (SSH)", note: "Ports 8080 and 3306 stay open, so the way in stays open.", kind: "Stops it now" },
  { ids: ["p22", "p8080", "p3306"], title: "Close all three ports to the internet", note: "Shuts the way in. Check first that you can still reach the server, for example with Session Manager.", kind: "Stops it now" },
  { ids: ["public"], title: "Make the backups private", note: "Deletes the one line in the bucket policy that lets everyone in.", kind: "Fixes the cause" },
  { ids: ["customer"], title: "Take customer records out of the role", note: "The server could still read the backups.", kind: "Fixes the cause" },
];

export const SERVERS: { name: string; id: string; state: State; title: string; say: string }[] = [
  { name: "acme-payments-api-prod", id: "i-0a1b…0001", state: "path", title: "Two ways to your data", say: "Open to the internet on three ports. Its role reads customer records and payment backups." },
  { name: "build-runner", id: "i-0a1b…0014", state: "possible", title: "One way, if we're missing something", say: "The way in is open. We couldn't read the key policy that protects the secret behind it." },
  { name: "marketing-site", id: "i-0a1b…0007", state: "open", title: "Open, nothing behind it", say: "Serves a public website on port 443. It has no role and holds no logins." },
  { name: "reporting-worker", id: "i-0a1b…0009", state: "closed", title: "Shut, with data behind it", say: "Its role reads the sales database. Only the missing route to the internet keeps people out." },
  { name: "old-bastion", id: "i-0a1b…0003", state: "closed", title: "Shut, with admin rights behind it", say: "Stopped since March. Starting it again would open a way to the whole account." },
  { name: "queue-consumer", id: "i-0a1b…0011", state: "quiet", title: "Nothing found", say: "No way in, and its role reaches one queue. Scanning SQS would show who else uses it." },
];
