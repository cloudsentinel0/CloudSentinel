import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { add, count, type Event, follow, NOTHING_YET } from "./events";

type Bare<E = Event> = E extends unknown ? Omit<E, "n"> : never;
const numbered = (...events: Bare[]) => events.map((event, i) => ({ ...event, n: i + 1 }) as Event);
const reply = (about: string, status: string): Bare => ({
  kind: "reply",
  call: "s3:GetBucketPolicy",
  about,
  status,
  rows: null,
  ms: 3,
});
const round = (number: number): Bare => ({ kind: "round", number, calls: 2, why: "Because" });
const SCAN = numbered(
  { kind: "started", scan: "s1", account: "aws:111122223333", service: "ec2", region: "us-east-1" },
  round(1),
  reply("policy of acme-a", "ok"),
  { kind: "waiting", lane: "s3", seconds: 4 },
  reply("policy of acme-b", "denied"),
  {
    kind: "picture",
    things: [{ id: "i-1", kind: "server", name: "acme", of: [] }],
    seen: { server: 3 },
    more: { server: 2 },
  },
  { kind: "settling" },
  reply("policy of acme-b", "ok"),
  { kind: "done", analysis: null },
);

test("one by one, all at once, or twice: the same story", () => {
  const whole = add(NOTHING_YET, SCAN);
  expect(SCAN.reduce((story, event) => add(story, [event]), NOTHING_YET)).toEqual(whole);
  expect(add(add(NOTHING_YET, SCAN.slice(0, 5)), SCAN)).toEqual(whole);
  expect(whole).toMatchObject({ heard: 9, region: "us-east-1", calls: 3, settling: true });
  expect(whole).toMatchObject({ things: [{ name: "acme" }], seen: { server: 3 }, more: { server: 2 } });
  expect(whole.end?.kind).toBe("done");
  expect(NOTHING_YET.answers.size).toBe(0);
});

test("a question that was asked twice counts once, with its last answer", () => {
  expect(count(add(NOTHING_YET, SCAN.slice(0, 5)))).toEqual({ read: 1, refused: 1, missed: 1 });
  expect(count(add(NOTHING_YET, SCAN))).toEqual({ read: 2, refused: 0, missed: 0 });
});

test("'there is none' is an answer, half an answer is a missed one", () => {
  const all = ["ok", "none", "partial", "denied", "throttled", "timeout", "region_off", "failed"];
  const story = add(NOTHING_YET, numbered(...all.map((status) => reply(status, status))));
  expect(count(story)).toEqual({ read: 2, refused: 1, missed: 6 });
});

test("slowed down until the next answer or the end", () => {
  const slowed = add(NOTHING_YET, SCAN.slice(0, 4));
  expect(slowed.slowed).toBe(4);
  expect(add(slowed, SCAN.slice(4, 5)).slowed).toBeNull();
  expect(add(slowed, [{ kind: "stopped", problem: null, analysis: null, n: 5 }]).slowed).toBeNull();
});

test("something changed meanwhile: another round after the second look", () => {
  const settled = add(NOTHING_YET, SCAN.slice(0, 7));
  const on = add(settled, [{ ...round(2), n: 8 } as Event]);
  expect([settled.settling, on.settling, on.rounds.length]).toEqual([true, false, 2]);
});

test("only the end is left of an old scan, and it counts although we heard more", () => {
  const story = add(NOTHING_YET, SCAN.slice(0, 5));
  const over = add(story, [{ kind: "done", analysis: null, n: 1 }]);
  expect([over.end?.kind, over.heard, over.calls]).toEqual(["done", 5, 2]);
});

class Stream extends EventTarget {
  static CLOSED = 2;
  static all: Stream[] = [];
  readyState = 1;
  onopen = () => {};
  onerror = () => {};
  constructor(readonly url: string) {
    super();
    Stream.all.push(this);
  }
  close() {
    this.readyState = 2;
  }
  say(...events: Event[]) {
    for (const event of events)
      this.dispatchEvent(new MessageEvent(event.kind, { data: JSON.stringify(event) }));
    vi.advanceTimersByTime(60);
  }
}
let hidden = false;
const look = (at: boolean) => {
  hidden = !at;
  document.dispatchEvent(new Event_("visibilitychange"));
};
const Event_ = globalThis.Event;
const newest = () => Stream.all.at(-1) as Stream;

beforeEach(() => {
  vi.useFakeTimers();
  vi.stubGlobal("EventSource", Stream);
  vi.spyOn(document, "hidden", "get").mockImplementation(() => hidden);
  hidden = false;
  Stream.all = [];
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

function listen() {
  const tell = vi.fn();
  const gone = vi.fn();
  const stop = follow("s 1", { tell, gone });
  return { tell, gone, stop, told: () => tell.mock.lastCall ?? [] };
}

test("draws once for many events, and closes at the end", () => {
  const { tell, told } = listen();
  expect(newest().url).toBe("/api/scans/s%201/events");
  newest().say(...SCAN);
  expect(tell).toHaveBeenCalledOnce();
  expect(told()[0]).toEqual(add(NOTHING_YET, SCAN));
  expect(newest().readyState).toBe(2);
  look(false);
  look(true);
  expect(Stream.all).toHaveLength(1);
});

test("nobody looks: closed. Looked at again: the same story from the start", () => {
  const { told, stop } = listen();
  newest().say(...SCAN.slice(0, 5));
  look(false);
  expect(newest().readyState).toBe(2);
  look(true);
  expect(Stream.all).toHaveLength(2);
  newest().say(...SCAN.slice(0, 6));
  expect(told()[0]).toEqual(add(NOTHING_YET, SCAN.slice(0, 6)));
  stop();
  expect(newest().readyState).toBe(2);
  look(true);
  expect(Stream.all).toHaveLength(2);
});

test("a short break goes unsaid, a longer one doesn't, and it goes on after the last number", () => {
  const { told, gone, tell } = listen();
  newest().say(...SCAN.slice(0, 5));
  newest().readyState = 0;
  newest().onerror();
  vi.advanceTimersByTime(500);
  newest().onopen();
  vi.advanceTimersByTime(5000);
  expect(tell).toHaveBeenCalledOnce();
  newest().onerror();
  vi.advanceTimersByTime(1100);
  expect(told()[1]).toBe(true);
  newest().onopen();
  expect(told()[1]).toBe(false);
  newest().say(...SCAN.slice(5));
  expect(told()[0]).toEqual(add(NOTHING_YET, SCAN));
  expect(gone).not.toHaveBeenCalled();
  expect(Stream.all).toHaveLength(1);
});

test("the browser gave up: somebody asks why, and a new stream opens", () => {
  const { gone, told, stop } = listen();
  newest().say(...SCAN.slice(0, 5));
  newest().readyState = 2;
  newest().onerror();
  expect(gone).toHaveBeenCalledOnce();
  vi.advanceTimersByTime(3100);
  expect(Stream.all).toHaveLength(2);
  newest().say(...SCAN);
  expect(told()[0]).toEqual(add(NOTHING_YET, SCAN));
  stop();
});
