import { afterEach, beforeEach, expect, test, vi } from "vitest";

const LOCKED = { code: "locked", what: "This page isn't connected.", do: "Open a new link." };
const JSON_ = { "content-type": "application/json" };
type Answer = () => Response | Promise<Response>;
const fine: Answer = () => new Response("[]", { headers: JSON_ });
const entered: Answer = () => new Response(null, { status: 204 });
const locked: Answer = () => new Response(JSON.stringify(LOCKED), { status: 401, headers: JSON_ });
const nobody: Answer = () => {
  throw new TypeError("Failed to fetch");
};

let codes: string[];
let listening: AbortController; // or the pages of earlier tests would still take the code out of the address

/** Each test starts with a page that was just loaded. The answers come one after the other, the last one stays. */
async function open(address: string, session: Answer[], scans: Answer[]) {
  vi.resetModules();
  history.replaceState(null, "", address);
  const next = (answers: Answer[]) => (answers.length > 1 ? answers.shift() : answers[0]) as Answer;
  vi.stubGlobal("fetch", async (request: Request) => {
    if (!request.url.endsWith("/api/session")) return next(scans)();
    codes.push((await request.json()).code);
    return next(session)();
  });
  const listen = window.addEventListener.bind(window);
  vi.stubGlobal("addEventListener", (type: string, tell: () => void) =>
    listen(type, tell, { signal: listening.signal }),
  );
  const page = await import("./session");
  page.openSession();
  return page;
}

beforeEach(() => {
  codes = [];
  listening = new AbortController();
  vi.useFakeTimers();
});
afterEach(() => {
  listening.abort();
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

test("the code leaves the address before anything is asked", async () => {
  const page = await open("/scan/s1?x=1#code=abc", [entered], [fine]);
  expect(location.href).toBe("http://127.0.0.1:8750/scan/s1?x=1");
  expect(page.currentSession()).toEqual({ kind: "opening" });
  const told = vi.fn();
  const stop = page.onSession(told);
  await vi.waitFor(() => expect(page.currentSession()).toEqual({ kind: "connected" }));
  expect(codes).toEqual(["abc"]);
  expect(told).toHaveBeenCalledOnce();
  stop();
});

test("without a code nothing is sent, and an old connection still counts", async () => {
  const page = await open("/", [locked], [fine]);
  await vi.waitFor(() => expect(page.currentSession().kind).toBe("connected"));
  expect(codes).toEqual([]);
});

test("a code that nobody heard is sent again, and only once more", async () => {
  const page = await open("/#code=abc", [nobody, entered], [fine]);
  await vi.waitFor(() => expect(page.currentSession().kind).toBe("not_running"));
  await vi.advanceTimersByTimeAsync(3000);
  await vi.waitFor(() => expect(page.currentSession().kind).toBe("connected"));
  await vi.advanceTimersByTimeAsync(30_000);
  expect(codes).toEqual(["abc", "abc"]);
});

test("a code that was taken isn't sent twice, even if the app goes away right after", async () => {
  const page = await open("/#code=abc", [entered], [nobody, fine]);
  await vi.waitFor(() => expect(page.currentSession().kind).toBe("not_running"));
  await vi.advanceTimersByTimeAsync(3000);
  await vi.waitFor(() => expect(page.currentSession().kind).toBe("connected"));
  expect(codes).toEqual(["abc"]);
});

test("a cookie that doesn't stay has its own words", async () => {
  const page = await open("/#code=abc", [entered], [locked]);
  await vi.waitFor(() => expect(page.currentSession()).toEqual({ kind: "no_cookies" }));
});

test("a refusal is shown in the words of the backend, and not tried again", async () => {
  const page = await open("/", [locked], [locked, fine]);
  await vi.waitFor(() =>
    expect(page.currentSession()).toEqual({ kind: "refused", what: LOCKED.what, do: LOCKED.do }),
  );
  await vi.advanceTimersByTimeAsync(30_000);
  expect(page.currentSession().kind).toBe("refused");
});

test("a new link in the same tab wins over a slow old one", async () => {
  let late = (_: Response) => {};
  const slow: Answer = () => new Promise<Response>((done) => (late = done));
  const page = await open("/#code=old", [slow, entered], [fine]);
  await vi.waitFor(() => expect(codes).toEqual(["old"]));
  history.replaceState(null, "", "/#code=new");
  dispatchEvent(new HashChangeEvent("hashchange"));
  await vi.waitFor(() => expect(page.currentSession().kind).toBe("connected"));
  late(await locked());
  await vi.advanceTimersByTimeAsync(10);
  expect(page.currentSession().kind).toBe("connected");
  expect(codes).toEqual(["old", "new"]);
});

test("a slow old link doesn't take the new code with it", async () => {
  let late = (_: Response) => {};
  const slow: Answer = () => new Promise<Response>((done) => (late = done));
  const page = await open("/#code=old", [slow, nobody, entered], [fine]);
  await vi.waitFor(() => expect(codes).toEqual(["old"]));
  history.replaceState(null, "", "/#code=new");
  dispatchEvent(new HashChangeEvent("hashchange"));
  await vi.waitFor(() => expect(page.currentSession().kind).toBe("not_running"));
  late(await entered());
  await vi.advanceTimersByTimeAsync(3000);
  expect(codes).toEqual(["old", "new", "new"]);
  expect(page.currentSession().kind).toBe("connected");
});

test("a connection that is lost later is noticed by any call", async () => {
  const page = await open("/", [locked], [fine, locked]);
  await vi.waitFor(() => expect(page.currentSession().kind).toBe("connected"));
  const { api, ask } = await import("./client");
  await ask(api.GET("/api/scans")).catch(() => {});
  await vi.waitFor(() =>
    expect(page.currentSession()).toEqual({ kind: "refused", what: LOCKED.what, do: LOCKED.do }),
  );
});

test("an app that was closed later is noticed by any call, and asked again", async () => {
  const page = await open("/", [locked], [fine, nobody, nobody, fine]);
  await vi.waitFor(() => expect(page.currentSession().kind).toBe("connected"));
  const { api, ask } = await import("./client");
  await ask(api.GET("/api/scans")).catch(() => {});
  await vi.waitFor(() => expect(page.currentSession().kind).toBe("not_running"));
  await vi.advanceTimersByTimeAsync(3000);
  await vi.waitFor(() => expect(page.currentSession().kind).toBe("connected"));
});

test("a late refusal from before the new link changes nothing", async () => {
  const page = await open("/", [locked], [fine, locked, fine]);
  await vi.waitFor(() => expect(page.currentSession().kind).toBe("connected"));
  const { api, ask } = await import("./client");
  await ask(api.GET("/api/scans")).catch(() => {});
  await vi.advanceTimersByTimeAsync(10);
  expect(page.currentSession().kind).toBe("connected");
});
