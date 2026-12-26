import { QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { type Account, type Coverage, newQueryClient, type Scan } from "../../api/queries";
import { Read } from "./Read";
import { headline, missedHow, policy } from "./words";

const line = (answered: number, missed: number, group = "S3 buckets") => ({
  group,
  say: "Names of all buckets.",
  answered,
  missed,
});
const gap = (count: number, refused = true, what = "Policy of acme-a") => ({
  what,
  refused,
  count,
  cause: "Add the permission s3:GetBucketPolicy to your sign-in.",
  permission: refused ? "s3:GetBucketPolicy" : null,
  means: "",
});
const ELSEWHERE = { regions_not_looked: [], services_not_covered: [] };
const GAPS: Coverage = {
  calls: [line(141, 3), line(4, 0, "Account")],
  not_read: [gap(3)],
  missing_permissions: ["kms:GetKeyPolicy", "s3:GetBucketPolicy"],
  ...ELSEWHERE,
};
const ALL: Coverage = { calls: [line(19, 0)], not_read: [], missing_permissions: [], ...ELSEWHERE };

let coverage: object;
let status: Scan["status"];
beforeEach(() => {
  coverage = GAPS;
  status = "done";
  vi.stubGlobal("fetch", async (request: Request) => {
    const last_scan = { status } as Scan;
    const accounts = [
      { id: "aws:444455556666", regions: [{ region: "us-east-1", last_scan: { status: "failed" } }] },
      { id: "aws:111122223333", regions: [{ region: "us-east-1", last_scan }] },
    ] as Account[];
    const answer = request.url.endsWith("/api/accounts") ? accounts : coverage;
    return new Response(JSON.stringify(answer), {
      status: "code" in answer ? 404 : 200,
      headers: { "content-type": "application/json" },
    });
  });
});
afterEach(() => vi.unstubAllGlobals());
const set = vi.fn();
const open = () =>
  render(
    <QueryClientProvider client={newQueryClient()}>
      <Read account="aws:111122223333" region="us-east-1" access={{ open: false, set }} />
    </QueryClientProvider>,
  );
const page = () => document.body.textContent;

test("what was read, what wasn't, and why", async () => {
  open();
  await screen.findByRole("heading", { level: 1, name: "We read 145 settings and missed three" });
  expect(page()).toContain("AWS refused three calls. Nothing we missed is counted as fine");
  expect(page()).toContain("This is about us-east-1 and what belongs to the whole account.");
  expect(screen.getByText("Policy of acme-a")).toBeTruthy();
  expect(screen.getByText("Add the permission s3:GetBucketPolicy to your sign-in.")).toBeTruthy();
  expect(screen.getByText("s3:GetBucketPolicy")).toBeTruthy(); // alone, to copy it by hand
  const [, first] = screen.getAllByRole("row");
  expect([...(first?.children ?? [])].map((cell) => cell.textContent)).toEqual([
    "S3 bucketsNames of all buckets.",
    "141",
    "3",
  ]);
});

test("almost everything refused: single permissions don't help, a role for reading does", async () => {
  coverage = { ...GAPS, calls: [line(2, 17)], not_read: [gap(17)] };
  open();
  await screen.findByRole("heading", { level: 1, name: "AWS refused almost everything" });
  fireEvent.click(screen.getByRole("button", { name: "Set up read access" }));
  expect(set).toHaveBeenCalledWith(true);
});

test("nothing missed: no list of gaps, no button", async () => {
  coverage = ALL;
  open();
  await screen.findByRole("heading", { level: 1, name: "We read all 19 settings we asked for" });
  expect(page()).not.toContain("couldn’t read");
  expect(screen.queryByRole("button")).toBeNull();
});

test.each([
  ["running", "A scan is running. This is what came back so far."],
  ["partial", "This scan is not complete, because the sign-in ended."],
  ["stopped", "This scan was stopped early, so it is not complete."],
  ["interrupted", "This scan was cut off when the app was closed, so it is not complete."],
  ["failed", "The newest scan failed, so this may not be complete."],
] as const)("a scan that is %s says so", async (now, words) => {
  status = now;
  open();
  await screen.findByText(words);
});

test("a finished scan has no such line, whatever happened in another account", async () => {
  open();
  await screen.findByRole("table");
  await new Promise((done) => setTimeout(done, 20));
  expect(page()).not.toContain("complete");
});

test("never scanned", async () => {
  coverage = { code: "no_result", what: "Nothing was scanned here yet.", do: "Start a scan." };
  open();
  await screen.findByRole("heading", { level: 1, name: "Nothing was scanned here yet" });
  expect(page()).toContain("Start a scan.");
});

test("names from strangers are written out", async () => {
  coverage = { ...GAPS, not_read: [gap(1, true, "Policy of acme\u202Egnp")] };
  open();
  await screen.findByText("Policy of acme[U+202E]gnp");
});

test("copies one policy with all permissions", async () => {
  const writeText = vi.fn(async (_: string) => {});
  vi.stubGlobal("navigator", { userAgent: "Mac", clipboard: { writeText } });
  open();
  fireEvent.click(await screen.findByRole("button", { name: "Copy the missing permissions" }));
  await screen.findByRole("button", { name: "Copied" });
  expect(JSON.parse(writeText.mock.lastCall?.[0] ?? "")).toEqual({
    Version: "2012-10-17",
    Statement: [{ Effect: "Allow", Action: ["kms:GetKeyPolicy", "s3:GetBucketPolicy"], Resource: "*" }],
  });
});

test("the browser refuses to copy: the text shows up, selected", async () => {
  const no = async () => Promise.reject(new Error("no"));
  vi.stubGlobal("navigator", { userAgent: "Mac", clipboard: { writeText: no } });
  open();
  fireEvent.click(await screen.findByRole("button", { name: "Copy the missing permissions" }));
  const box = await screen.findByRole<HTMLTextAreaElement>("textbox", { name: /Press Command\s+C/ });
  await waitFor(() => expect(box.selectionEnd).toBe(box.value.length));
  expect(box.value).toBe(policy(GAPS.missing_permissions));
});

test("the words count refusals and other gaps apart", () => {
  const of = (...not_read: Coverage["not_read"]) => missedHow({ ...ALL, not_read })?.split(". ")[0];
  expect(of()).toBeUndefined();
  expect(of(gap(1))).toBe("AWS refused one call");
  expect(of(gap(1, false), gap(1, false))).toBe("Two calls brought no full answer");
  expect(of(gap(1499), gap(1), gap(2, false))).toBe(
    "AWS refused 1,500 calls, and two brought no full answer",
  );
  expect(headline({ ...ALL, calls: [line(2, 17)], not_read: [gap(17)] })).toBe(
    "AWS refused almost everything",
  );
  expect(headline({ ...ALL, calls: [line(2, 17)], not_read: [gap(17, false)] })).toBe(
    "We read 2 settings and missed 17",
  );
});
