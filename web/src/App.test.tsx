import { act, render, screen } from "@testing-library/react";
import { beforeEach, expect, test, vi } from "vitest";
import type { Session } from "./api/session";

let session: Session;
vi.mock("./api/session", () => ({ currentSession: () => session, onSession: () => () => {} }));
const { App } = await import("./App");

beforeEach(() => {
  session = { kind: "opening" };
});

test("says nothing for a moment, then that it is connecting", () => {
  vi.useFakeTimers();
  render(<App />);
  expect(screen.queryByRole("heading")).toBeNull();
  act(() => vi.advanceTimersByTime(300));
  expect(screen.getByRole("heading").textContent).toBe("Connecting");
  vi.useRealTimers();
});

test.each([
  [{ kind: "not_running" }, "CloudSentinel isn’t running", "keeps trying"],
  [{ kind: "no_cookies" }, "Your browser blocks cookies for this page", "press Enter in the terminal"],
  [{ kind: "refused", what: "This link was used.", do: "Get a new one." }, "This link was used", "Get a new"],
] satisfies [Session, string, string][])("%o", (now, title, text) => {
  session = now;
  render(<App />);
  expect(screen.getByRole("heading", { level: 1 }).textContent).toBe(title);
  expect(screen.getByText(new RegExp(text))).toBeTruthy();
});

test("connected: the Start page", async () => {
  vi.stubGlobal("scrollTo", () => {});
  vi.stubGlobal("fetch", async () => new Response("[]", { headers: { "content-type": "application/json" } }));
  session = { kind: "connected" };
  render(<App />);
  expect((await screen.findByRole("heading", { level: 1 })).textContent).toBe("See how someone could get in");
  expect(location.pathname).toBe("/start");
  vi.unstubAllGlobals();
});
