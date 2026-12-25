import { QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import type { Checked, Profile } from "../../api/queries";
import { newQueryClient } from "../../api/queries";

const went = vi.fn();
vi.mock("@tanstack/react-router", () => ({
  useNavigate: () => went,
  Link: ({ to, children }: { to: string; children: string }) => <a href={to}>{children}</a>,
}));
const { Start } = await import("./Start");

const LAB: Profile = { name: "lab", kind: "keys", region: "eu-west-1" };
const CHECKED: Checked = {
  account: "aws:111122223333",
  number: "111122223333",
  name: "lab",
  who: "role/CloudSentinelRead",
  kind: "role",
  hint: null,
  region: "eu-west-1",
  regions: [
    { name: "eu-west-1", on: true },
    { name: "zz-new-1", on: true },
    { name: "me-south-1", on: false },
  ],
  services: [],
  last_scan: null,
};
const problem = (code: string, what: string, extra = {}) => ({ code, what, do: "Do this.", ...extra });

type Route = (body: { profile: string; region: string }) => unknown | Promise<unknown>;
let routes: Record<string, Route>;
let asked: [string, unknown][];

beforeEach(() => {
  asked = [];
  routes = { "/api/profiles": () => [LAB], "/api/check": () => CHECKED, "/api/scans": () => ({ id: "s1" }) };
  vi.stubGlobal("fetch", async (request: Request) => {
    const path = new URL(request.url).pathname;
    const body = request.method === "POST" ? await request.json() : null;
    asked.push([path, body]);
    const answer = (await routes[path]?.(body)) as { code?: string };
    return new Response(JSON.stringify(answer), {
      status: answer.code ? 409 : 200,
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
      <Start />
    </QueryClientProvider>,
  );
const user = userEvent.setup();
const box = (name: string) => screen.getByRole("combobox", { name });
async function choose(what: string, which: RegExp) {
  await waitFor(() => expect(screen.queryByRole("listbox")).toBeNull()); // the one before is closed
  await waitFor(() => expect(box(what).hasAttribute("data-disabled")).toBe(false));
  await user.click(box(what));
  await user.click(await screen.findByRole("option", { name: which }));
}
const start = () => screen.getByRole("button", { name: "Start scan" });
const missing = () => document.getElementById(start().getAttribute("aria-describedby") ?? "")?.textContent;
const again = () => user.click(screen.getByRole("button", { name: "Check again" }));

test("AWS isn't asked before somebody chose a profile", async () => {
  open();
  await waitFor(() => expect(box("AWS profile on this computer").textContent).toContain("Choose a profile"));
  await user.click(start());
  expect(asked.map(([path]) => path)).toEqual(["/api/profiles"]);
  expect(missing()).toBe("Choose a profile first");
});

test("three choices, and the scan starts with exactly those", async () => {
  open();
  await choose("AWS profile on this computer", /lab/);
  expect(asked.at(-1)).toEqual(["/api/check", { profile: "lab", region: "eu-west-1" }]);
  await screen.findByText(/as role/);
  expect(missing()).toBe("Choose a region first");
  await choose("Region", /zz-new-1/); // a region we have no name for
  expect(missing()).toBe("Choose a service first");
  await user.click(start());
  expect(asked.map(([path]) => path)).not.toContain("/api/scans");
  await choose("Start from", /EC2/);
  await user.click(start());
  await waitFor(() => expect(went).toHaveBeenCalledWith({ to: "/scan/$scan", params: { scan: "s1" } }));
  expect(asked.at(-1)).toEqual(["/api/scans", { profile: "lab", region: "zz-new-1", service: "ec2" }]);
});

test("another profile: the region is chosen again, and a late answer about the first one doesn't count", async () => {
  let late = (_: unknown) => {};
  routes["/api/profiles"] = () => [LAB, { name: "work", kind: "sso", region: null }];
  routes["/api/check"] = ({ profile }) =>
    profile === "lab"
      ? new Promise((done) => (late = done))
      : { ...CHECKED, number: "444455556666", name: "work" };
  open();
  await choose("AWS profile on this computer", /lab/);
  await screen.findByText("Asking AWS who this is");
  expect(missing()).toBe("First AWS has to say who this is");
  await choose("AWS profile on this computer", /work/);
  await screen.findByText("4444 5555 6666");
  late(CHECKED);
  await new Promise((done) => setTimeout(done, 20));
  expect(screen.queryByText("1111 2222 3333")).toBeNull();
  await choose("Region", /eu-west-1/);
  await choose("AWS profile on this computer", /lab/);
  expect(box("Region").textContent).toContain("Choose a region");
});

test("a sign-in that has ended: what to do, and check again", async () => {
  routes["/api/check"] = () =>
    problem("signed_out", "It has ended.", { command: "aws sso login --profile lab" });
  open();
  await choose("AWS profile on this computer", /lab/);
  await screen.findByText("It has ended.");
  expect(screen.getByText("aws sso login --profile lab")).toBeTruthy();
  routes["/api/check"] = () => CHECKED;
  await again();
  await screen.findByText("1111 2222 3333");
});

test("no profile on this computer", async () => {
  routes["/api/profiles"] = () => [];
  open();
  await screen.findByText("No AWS sign-in found on this computer.");
  routes["/api/profiles"] = () => [LAB];
  await again();
  await waitFor(() => expect(box("AWS profile on this computer").textContent).toContain("Choose a profile"));
});

test("the keys from the terminal have no name", async () => {
  routes["/api/profiles"] = () => [{ name: "", kind: "environment", region: null }];
  open();
  await choose("AWS profile on this computer", /From the terminal/);
  await waitFor(() => expect(asked.at(-1)).toEqual(["/api/check", { profile: "", region: "us-east-1" }]));
  await screen.findByText("1111 2222 3333");
});

test("regions can't be listed: type one", async () => {
  routes["/api/check"] = () => ({
    ...CHECKED,
    regions: null,
    hint: "This sign-in can probably do more than read.",
  });
  open();
  await choose("AWS profile on this computer", /lab/);
  const field = await screen.findByRole("textbox", { name: "Region" });
  await choose("Start from", /EC2/);
  await user.type(field, "eu-west");
  expect(missing()).toBe("Choose a region first");
  await user.type(field, "-1");
  expect(missing()).toBe("");
  expect(screen.getByText("This sign-in can probably do more than read.")).toBeTruthy();
});

test("regions that are switched off aren't offered", async () => {
  open();
  await choose("AWS profile on this computer", /lab/);
  await waitFor(() => expect(box("Region").hasAttribute("data-disabled")).toBe(false));
  await waitFor(() => expect(screen.queryByRole("listbox")).toBeNull());
  await user.click(box("Region"));
  const offered = (await screen.findAllByRole("option")).map((one) => one.textContent);
  expect(offered).toEqual(["eu-west-1, Ireland", "zz-new-1"]);
});

const LAST = { id: "s0", account: CHECKED.account, region: "eu-west-1", started_at: "2020-12-23T12:00:00Z" };
test.each([
  [
    "done",
    /Last read on 23 December 2020, .* in eu-west-1\./,
    "Show that result",
    "/a/$account/$region/read",
  ],
  ["running", /A scan is running\./, "Show it", "/scan/$scan"],
])("the last scan of this account is %s", async (status, words, link, to) => {
  routes["/api/check"] = () => ({ ...CHECKED, last_scan: { ...LAST, status } });
  open();
  await choose("AWS profile on this computer", /lab/);
  await screen.findByText(words);
  expect(screen.getByRole("link", { name: link }).getAttribute("href")).toBe(to);
});

test("a scan is running already: the button leads there", async () => {
  routes["/api/scans"] = () => problem("scan_running", "A scan is already running.", { scan: "s7" });
  open();
  await choose("AWS profile on this computer", /lab/);
  await choose("Region", /eu-west-1/);
  await choose("Start from", /EC2/);
  await user.click(start());
  await user.click(await screen.findByRole("button", { name: "Show it" }));
  expect(went).toHaveBeenCalledWith({ to: "/scan/$scan", params: { scan: "s7" } });
});
