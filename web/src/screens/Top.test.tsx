import { QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { newQueryClient } from "../api/queries";

let params: Record<string, string>;
const went = vi.fn();
vi.mock("@tanstack/react-router", () => ({
  useNavigate: () => went,
  useParams: () => params,
  Link: ({
    to,
    params: into,
    children,
  }: {
    to: string;
    params: Record<string, string>;
    children: string;
  }) => <a href={to.replace(/\$(\w+)/g, (_, name: string) => into[name] ?? "?")}>{children}</a>,
}));
const { Top } = await import("./Top");

const NOW = Date.now();
const place = (region: string, minutes: number, status = "done") => ({
  region,
  last_scan: { id: `scan-${region}`, status, started_at: new Date(NOW - minutes * 60_000).toISOString() },
});
let accounts: object[];
let asked: number;
beforeEach(() => {
  params = { account: "aws:111122223333", region: "us-east-1" };
  asked = 0;
  accounts = [
    { id: "aws:111122223333", number: "111122223333", name: "lab", regions: [place("us-east-1", 12)] },
    { id: "aws:444455556666", number: "444455556666", name: null, regions: [place("eu-west-1", 3)] },
  ];
  vi.stubGlobal("fetch", async () => {
    asked += 1;
    return new Response(JSON.stringify(accounts), { headers: { "content-type": "application/json" } });
  });
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});
const open = () =>
  render(
    <QueryClientProvider client={newQueryClient()}>
      <Top />
    </QueryClientProvider>,
  );
const tab = () => screen.findByRole("link", { name: "What we read" });

test("nothing scanned yet: only the name of the app", async () => {
  accounts = [];
  open();
  await waitFor(() => expect(asked).toBe(1));
  expect(document.body.textContent).toBe("CloudSentinel");
});

test("on a result: where it is from, how old it is, and scan again", async () => {
  open();
  expect((await tab()).getAttribute("href")).toBe("/a/aws:111122223333/us-east-1/read");
  expect(document.body.textContent).toContain("lab in us-east-1, read 12 minutes ago");
  expect(screen.getByText("read 12 minutes ago").className).not.toContain("honey");
  await userEvent.click(screen.getByRole("button", { name: "Scan again" }));
  expect(went).toHaveBeenCalledWith({ to: "/start" });
});

test("older than a day turns honey", async () => {
  accounts = [{ id: params.account, number: "1", name: "lab", regions: [place("us-east-1", 3 * 1440)] }];
  open();
  expect((await screen.findByText("read 3 days ago")).className).toContain("honey");
});

test("on another page the link leads to the newest result", async () => {
  params = {};
  open();
  expect((await tab()).getAttribute("href")).toBe("/a/aws:444455556666/eu-west-1/read");
  expect(screen.queryByRole("button")).toBeNull();
  expect(document.body.textContent).not.toContain("ago");
});

test("a scan runs: the bar leads to it, asks again, and offers no second one", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  accounts = [{ id: params.account, number: "1", name: "lab", regions: [place("us-east-1", 0, "running")] }];
  open();
  const link = await screen.findByRole("link", { name: "Reading lab in us-east-1" });
  expect(link.getAttribute("href")).toBe("/scan/scan-us-east-1");
  expect(screen.queryByRole("button")).toBeNull();
  accounts = [{ id: params.account, number: "1", name: "lab", regions: [place("us-east-1", 0)] }];
  await vi.advanceTimersByTimeAsync(3100);
  await screen.findByText("read just now");
  const before = asked;
  await vi.advanceTimersByTimeAsync(10_000);
  expect(asked).toBe(before);
});
