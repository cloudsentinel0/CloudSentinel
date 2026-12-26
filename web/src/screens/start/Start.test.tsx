import { QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import POLICY from "../../../../src/cloudsentinel/collect/scanner-policy.json";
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
      <Page />
    </QueryClientProvider>,
  );
function Page() {
  const [shown, set] = useState(false);
  return <Start access={{ open: shown, set }} />;
}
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
    problem("signed_out", "The sign-in for lab has ended.", { command: "aws sso login --profile lab" });
  open();
  await choose("AWS profile on this computer", /lab/);
  await screen.findByRole("heading", { level: 2, name: "The sign-in for lab has ended" });
  expect(screen.getByText("aws sso login --profile lab")).toBeTruthy();
  await user.click(screen.getByRole("button", { name: "Copy" }));
  expect(await navigator.clipboard.readText()).toBe("aws sso login --profile lab");
  expect(screen.queryByRole("button", { name: "Set up read access" })).toBeNull();
  expect(document.body.textContent).not.toContain("It reads settings only."); // one thing at a time
  routes["/api/check"] = () => CHECKED;
  await again();
  await screen.findByText("1111 2222 3333");
});

test("rows 1 and 169: no sign-in on this computer, three steps to the first scan", async () => {
  routes["/api/profiles"] = () => [];
  open();
  await screen.findByText(/No AWS sign-in found on this computer\./);
  expect(screen.getAllByRole("heading", { level: 2 }).map((one) => one.textContent)).toEqual([
    "1. Sign in with the AWS tools",
    "2. Let it only read",
    "3. Come back here",
  ]);
  expect(screen.queryByRole("combobox")).toBeNull();
  for (const [kind, command] of [
    ["Browser", "aws login"],
    ["Identity Center", "aws configure sso"],
    ["Access keys", "aws configure"],
  ] as const) {
    await user.click(screen.getByRole("tab", { name: kind }));
    expect(screen.getByRole("tabpanel").textContent).toBe(`${command}Copy`);
  }
  expect(screen.queryByText("Still no sign-in found.")).toBeNull();
  await again();
  await screen.findByText("Still no sign-in found.");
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

// ---- "Set up read access"

const sheet = () => screen.findByRole("dialog", { name: "Set up read access" });
/** The three pieces, exactly as they are copied. */
async function pieces() {
  await user.click(await screen.findByRole("button", { name: "Set up read access" }));
  await sheet();
  const got: string[] = [];
  for (const name of ["Copy the command", "Copy the commands", "Copy the lines"]) {
    await user.click(screen.getByRole("button", { name }));
    got.push(await navigator.clipboard.readText());
  }
  return got;
}

test("the policy, the role and the profile, and Esc closes the sheet", async () => {
  routes["/api/profiles"] = () => [];
  open();
  await user.click(await screen.findByRole("button", { name: "Set up read access" }));
  const field = within(await sheet()).getByRole("textbox", { name: "Your account number" });
  expect(document.body.textContent).toContain("115 permissions that only read settings. 24 more are denied");
  await user.type(field, "1111-2222-333");
  expect(document.body.textContent).toContain("arn:aws:iam::YOUR-ACCOUNT-NUMBER:role"); // half a number is none
  await user.type(field, "3-4");
  expect((field as HTMLInputElement).value).toBe("111122223333");
  await user.keyboard("{Escape}");
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  const [policy = "", role = "", lines = ""] = await pieces();
  const [, text] =
    /^aws iam create-policy --policy-name CloudSentinelRead --policy-document '([^']+)'$/.exec(policy) ?? [];
  expect(JSON.parse(text ?? "")).toEqual(POLICY);
  const [, trust] = /--assume-role-policy-document '([^']+)'\n/.exec(role) ?? [];
  expect(JSON.parse(trust ?? "").Statement[0].Principal.AWS).toBe("arn:aws:iam::111122223333:root");
  expect(role).toContain("--policy-arn arn:aws:iam::111122223333:policy/CloudSentinelRead");
  expect(lines).toBe(
    "[profile cloudsentinel]\nrole_arn = arn:aws:iam::111122223333:role/CloudSentinelRead\nsource_profile = YOUR-PROFILE\nregion = us-east-1",
  );
});

test("a root user: the way to a role, and never the root sign-in as its source", async () => {
  routes["/api/profiles"] = () => [LAB, { ...LAB, name: "cloudsentinel" }];
  routes["/api/check"] = () => problem("root_user", "This is the root user, which can do everything.");
  open();
  await choose("AWS profile on this computer", /lab/);
  const [, , lines] = await pieces();
  expect(document.body.textContent).toContain("The root user can’t take a role");
  // a second profile with the same name would make the whole file unreadable for every AWS tool
  expect(lines).toBe(
    "[profile cloudsentinel-2]\nrole_arn = arn:aws:iam::YOUR-ACCOUNT-NUMBER:role/CloudSentinelRead\nsource_profile = YOUR-PROFILE\nregion = eu-west-1",
  );
});

test("a problem with more than one sentence: the first is the headline", async () => {
  routes["/api/check"] = () => problem("wrong_key", "AWS doesn't accept the key of lab. It may be deleted.");
  open();
  await choose("AWS profile on this computer", /lab/);
  await screen.findByRole("heading", { level: 2, name: "AWS doesn't accept the key of lab" });
  expect(document.body.textContent).toContain("It may be deleted. Do this.");
});
