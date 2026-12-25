import { afterEach, expect, test, vi } from "vitest";
import { api, ask, NotRunning, Refused, whenLost } from "./client";

const answer = (status: number, body: unknown) =>
  vi.stubGlobal("fetch", async () => new Response(JSON.stringify(body), { status, headers: JSON_ }));
const JSON_ = { "content-type": "application/json" };
const caught = () => ask(api.GET("/api/scans")).catch((error: unknown) => error);

afterEach(() => vi.unstubAllGlobals());

test("gives the data", async () => {
  answer(200, []);
  expect(await ask(api.GET("/api/scans"))).toEqual([]);
});

test("a refusal carries the words of the backend", async () => {
  answer(409, { code: "scan_running", what: "A scan is running.", do: "Wait.", scan: "s1" });
  const error = await caught();
  expect(error).toBeInstanceOf(Refused);
  expect((error as Refused).problem).toMatchObject({ what: "A scan is running.", scan: "s1" });
});

test("no answer, and an answer that isn't ours, are the same: nobody is there", async () => {
  vi.stubGlobal("fetch", async () => {
    throw new TypeError("Failed to fetch");
  });
  expect(await caught()).toBeInstanceOf(NotRunning);
  answer(502, { message: "bad gateway" }); // what Vite says while the backend is off
  expect(await caught()).toBeInstanceOf(NotRunning);
  vi.stubGlobal("fetch", async () => new Response("", { status: 500 }));
  expect(await caught()).toBeInstanceOf(NotRunning);
});

test("a lost connection is told to the whole page, other refusals aren't", async () => {
  const told = vi.fn();
  const stop = whenLost(told);
  answer(404, { code: "not_found", what: "Not here.", do: "Go back." });
  await caught();
  expect(told).not.toHaveBeenCalled();
  answer(401, { code: "locked", what: "Not connected.", do: "Open a new link." });
  await caught();
  expect(told).toHaveBeenCalledOnce();
  answer(502, {});
  await caught();
  expect(told).toHaveBeenCalledTimes(2);
  stop();
  await caught();
  expect(told).toHaveBeenCalledTimes(2);
});
