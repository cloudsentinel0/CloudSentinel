import { QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { add, type Event, NOTHING_YET, type Story } from "../../api/events";
import { newQueryClient } from "../../api/queries";

const went = vi.fn();
vi.mock("@tanstack/react-router", () => ({ useNavigate: () => went }));
let tell: (story: Story, lost?: boolean) => void;
vi.mock("../../api/events", async (real) => ({
  ...(await real<typeof import("../../api/events")>()),
  follow: (_: string, to: { tell: typeof tell }) => {
    tell = (story, lost = false) => act(() => to.tell(story, lost));
    return () => {};
  },
}));
const { Scan } = await import("./Scan");

const PROBLEM = {
  code: "signed_out",
  what: "The sign-in ended.",
  do: "Sign in again, then scan once more.",
  command: "aws sso login --profile lab",
};
const LINE = {
  id: "s1",
  account: "aws:111122223333",
  service: "ec2",
  region: "us-east-1",
  status: "running",
  started_at: "2026-12-25T12:00:00Z",
  ended_at: null,
  rounds: 1,
  calls: {},
  paths: null,
  problem: null,
};
let asked: string[];
let line: object;
beforeEach(() => {
  asked = [];
  line = LINE;
  vi.stubGlobal("fetch", async (request: Request) => {
    asked.push(`${request.method} ${new URL(request.url).pathname}`);
    return new Response(JSON.stringify(line), {
      status: "code" in line ? 404 : 200,
      headers: { "content-type": "application/json" },
    });
  });
});
afterEach(() => {
  vi.unstubAllGlobals();
  went.mockReset();
});

const open = () =>
  render(
    <QueryClientProvider client={newQueryClient()}>
      <Scan id="s1" />
    </QueryClientProvider>,
  );
let n = 0;
const story = (before: Story, ...events: object[]) =>
  add(
    before,
    events.map((event) => ({ ...event, n: ++n }) as Event),
  );
const reply = (about: string, status = "ok") => ({
  kind: "reply",
  call: "x:Y",
  about,
  status,
  rows: 1,
  ms: 1,
});
const thing = (kind: string, name: string, ...of: string[]) => ({ id: name, kind, name, of });
const picture = (seen: object, things: object[] = [], more: object = {}) => ({
  kind: "picture",
  things,
  seen,
  more,
});
const begun = () =>
  story(
    NOTHING_YET,
    { kind: "started", scan: "s1", account: LINE.account, service: "ec2", region: "us-east-1" },
    { kind: "round", number: 1, calls: 18, why: "What this service shows on its own page" },
  );
const heading = () => screen.getByRole("heading", { level: 1 }).textContent;
const says = (text: string) => expect(document.body.textContent).toContain(text);
const never = (text: string) => expect(document.body.textContent).not.toContain(text);

test("a scan from its first second to its end", async () => {
  open();
  await waitFor(() => expect(heading()).toBe("Signing in"));
  let now = begun();
  tell(now);
  expect(heading()).toBe("Following the connections");
  says("What this service shows on its own page. 18 calls");
  expect(screen.getByRole("listitem").getAttribute("aria-current")).toBe("step");
  now = story(now, reply("a"), reply("b", "denied"), picture({ bucket: 1 }));
  tell(now);
  says("2 calls so far, one refused. You can leave this page, the scan keeps going.");
  says("No servers in us-east-1 so far. Found 1 bucket so far.");
  now = story(now, { kind: "waiting", lane: "s3", seconds: 3.2 });
  tell(now);
  expect(screen.getByRole("status").textContent).toBe("AWS asked us to slow down. Going on in 4 seconds.");
  now = story(now, reply("c"), picture({ server: 1, bucket: 2 }), { kind: "settling" });
  tell(now);
  expect(screen.getByRole("status").textContent).toBe("");
  says("Found 1 server and 2 buckets so far.");
  never("No servers");
  says("A second look");
  tell(story(now, { kind: "done", analysis: null }));
  expect(heading()).toBe("Done. We read 2 settings and missed one");
  says("3 calls, one refused. Everything we read is saved.");
  says("Found 1 server and 2 buckets.");
  never("so far");
  expect(document.querySelector("[aria-current]")).toBeNull();
  expect(screen.queryByRole("button", { name: "Stop scan" })).toBeNull();
});

test("the end leads to what was read", async () => {
  open();
  await waitFor(() => expect(heading()).toBe("Signing in"));
  tell(story(begun(), reply("a"), { kind: "done", analysis: null }));
  await userEvent.click(await screen.findByRole("button", { name: "Show what we read" }));
  expect(went).toHaveBeenCalledWith({
    to: "/a/$account/$region/read",
    params: { account: LINE.account, region: "us-east-1" },
  });
  expect(asked.filter((one) => one === "GET /api/scans/s1").length).toBeGreaterThan(1); // its state is new
});

test("nothing missed, and every number is said, also of what isn't on the map", () => {
  open();
  const seen = { network: 1, server: 1300, load_balancer: 2 };
  tell(story(begun(), reply("a"), picture(seen), { kind: "done" }));
  expect(heading()).toBe("Done. We read all 1 setting we asked for");
  says("Found 1,300 servers, 2 load balancers and 1 network.");
});

test("the map: what belongs to what, once, and how many more there are", () => {
  open();
  const things = [
    thing("server", "web"),
    thing("server", "batch"),
    thing("role", "reader", "web", "batch"),
    thing("bucket", "records", "reader"),
  ];
  tell(story(begun(), picture({ server: 296, role: 1, bucket: 11 }, things, { server: 294, bucket: 1 })));
  const list = screen.getByRole("list", { name: "Found so far" });
  const lines = within(list)
    .getAllByRole("listitem")
    .map((one) => one.firstElementChild?.textContent);
  expect(lines).toEqual(["webServer", "readerRole, on 2 servers", "recordsBucket", "batchServer"]);
  says("294 more servers, 1 more bucket");
  expect(document.querySelectorAll("svg path[d^=M]").length).toBe(3); // one for each connection
});

test("no more than twelve panes of glass", () => {
  open();
  const servers = Array.from({ length: 6 }, (_, i) => thing("server", `s${i}`));
  const roles = servers.map((one) => thing("role", `role of ${one.name}`, one.name));
  const glass = () => document.querySelectorAll("[data-pane]").length;
  tell(story(begun(), picture({ server: 6 }, [...servers, ...roles.slice(0, 4)])));
  expect(glass()).toBe(10);
  tell(story(begun(), picture({ server: 6 }, [...servers, ...roles])));
  expect(glass()).toBe(6);
});

test("Stop can't be pressed twice", async () => {
  open();
  tell(begun());
  const button = screen.getByRole("button", { name: "Stop scan" });
  await userEvent.click(button);
  await waitFor(() =>
    expect(screen.getByRole("status").textContent).toBe(
      "Stopping. Finishing the calls that are on their way.",
    ),
  );
  await userEvent.click(button);
  expect(asked.filter((one) => one.startsWith("POST"))).toEqual(["POST /api/scans/s1/stop"]);
  tell(story(begun(), { kind: "stopped", problem: null }));
  expect(heading()).toBe("Stopped. This result is not complete");
  expect(screen.getByRole("status").textContent).toBe("");
});

test.each([
  ["stopped", "This result is not complete"],
  ["failed", "The scan failed"],
])("%s with a problem: what happened, what to do, the command", async (kind, title) => {
  open();
  await waitFor(() => expect(heading()).toBe("Signing in"));
  tell(story(begun(), reply("a"), { kind, problem: PROBLEM }));
  expect(heading()).toBe(title);
  for (const text of ["The sign-in ended", PROBLEM.do, PROBLEM.command, "Everything we read is saved."])
    says(text);
  expect(screen.queryByRole("button", { name: /^Show/ }) === null).toBe(kind === "failed");
  await userEvent.click(screen.getByRole("button", { name: "Scan again" }));
  expect(went).toHaveBeenCalledWith({ to: "/start" });
});

test("a lost connection is said, and taken back", () => {
  open();
  tell(begun(), true);
  says("Lost the connection to CloudSentinel. Trying again.");
  tell(begun());
  never("Lost the connection");
});

test("an old scan has only its end left", () => {
  open();
  tell(story(NOTHING_YET, { kind: "done", analysis: null }));
  expect(heading()).toBe("Done");
  never("0 calls");
});

test("a scan that isn't here any more", async () => {
  line = { code: "not_found", what: "This isn't here any more.", do: "It may have gone with an old scan." };
  open();
  await waitFor(() => expect(heading()).toBe("This isn't here any more"));
  says("It may have gone with an old scan.");
});
