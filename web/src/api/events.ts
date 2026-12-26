import type { components } from "./types";

type Shapes = components["schemas"];
export type Event = Shapes["Event"] & { n: number };
type End = Shapes["Done"] | Shapes["StoppedEarly"] | Shapes["Failed"];

/** What a scan said so far. Built only from its events, so playing them again gives the same. */
export interface Story {
  heard: number;
  region: string | null;
  rounds: Shapes["Round"][];
  calls: number;
  /** The last answer to each question. Some are asked twice, and then only the second one counts. */
  answers: ReadonlyMap<string, string>;
  /** On the map. What doesn't fit there is only counted: `seen` is all there are, `more` belongs there too. */
  things: Shapes["SeenThing"][];
  seen: Record<string, number> | null;
  more: Record<string, number>;
  /** Seconds that AWS makes us wait, until the next answer comes. */
  slowed: number | null;
  settling: boolean;
  end: End | null;
}

export const NOTHING_YET: Story = {
  heard: 0,
  region: null,
  rounds: [],
  calls: 0,
  answers: new Map(),
  things: [],
  seen: null,
  more: {},
  slowed: null,
  settling: false,
  end: null,
};

const KINDS: Event["kind"][] = [
  "started",
  "round",
  "reply",
  "picture",
  "waiting",
  "settling",
  "done",
  "stopped",
  "failed",
];

/** Many at once: after a reload thousands can come together. */
export function add(before: Story, events: Event[]): Story {
  const answers = new Map(before.answers);
  const now: Story = { ...before, rounds: [...before.rounds], answers };
  for (const event of events) {
    const last = event.kind === "done" || event.kind === "stopped" || event.kind === "failed";
    // An old scan has only its end left, and that is number 1 again
    if (event.n <= now.heard && !last) continue;
    now.heard = Math.max(now.heard, event.n);
    switch (event.kind) {
      case "started":
        now.region = event.region;
        break;
      case "round":
        now.rounds.push(event);
        now.settling = false; // something had changed, so it follows the connections once more
        break;
      case "reply":
        now.calls += 1;
        now.slowed = null;
        answers.set(`${event.call} ${event.about}`, event.status);
        break;
      case "picture":
        now.things = event.things;
        now.seen = event.seen;
        now.more = event.more;
        break;
      case "waiting":
        now.slowed = event.seconds;
        break;
      case "settling":
        now.settling = true;
        break;
      default:
        now.end = event;
        now.slowed = null;
    }
  }
  return now;
}

const ANSWERED = new Set(["ok", "none"]); // "there is none" is an answer too

/** Half an answer is a missed one: we can't say what the rest held. */
export function count(story: Story) {
  let read = 0;
  let refused = 0;
  for (const status of story.answers.values()) {
    if (ANSWERED.has(status)) read += 1;
    if (status === "denied") refused += 1;
  }
  return { read, refused, missed: story.answers.size - read };
}

interface Listener {
  tell: (story: Story, lost: boolean) => void;
  /** The browser gave up. Somebody has to find out why. */
  gone: () => void;
}

const TOGETHER = 50; // ms. Draws once for all events that come close together
const HICCUP = 1000; // ms. A shorter break isn't worth a word
const AGAIN = 3000; // ms

/** Listens until the scan ends, and only while somebody looks: a browser has few connections to one address. */
export function follow(scan: string, { tell, gone }: Listener): () => void {
  let story = NOTHING_YET;
  let source: EventSource | null = null;
  let came: Event[] = [];
  let lost = false;
  let drawing: number | undefined;
  let worry: number | undefined;
  let retry: number | undefined;

  function draw() {
    drawing = undefined;
    story = add(story, came); // a new stream begins with event 1 again. What we know is skipped
    came = [];
    tell(story, lost);
    if (story.end) stop();
  }

  function hear(message: MessageEvent<string>) {
    came.push(JSON.parse(message.data) as Event);
    drawing ??= window.setTimeout(draw, TOGETHER);
  }

  function found() {
    clearTimeout(worry);
    worry = undefined;
    if (!lost) return;
    lost = false;
    tell(story, lost);
  }

  function broke() {
    worry ??= window.setTimeout(() => {
      lost = true;
      tell(story, lost);
    }, HICCUP);
    if (source?.readyState !== EventSource.CLOSED) return; // it tries again by itself, from the last number on
    gone();
    clearTimeout(retry);
    retry = window.setTimeout(open, AGAIN);
  }

  function open() {
    close();
    source = new EventSource(`/api/scans/${encodeURIComponent(scan)}/events`);
    for (const kind of KINDS) source.addEventListener(kind, hear);
    source.onopen = found;
    source.onerror = broke;
  }

  function close() {
    source?.close();
    source = null;
    came = [];
    for (const timer of [drawing, worry, retry]) clearTimeout(timer);
    drawing = worry = retry = undefined;
  }

  const look = () => (document.hidden ? close() : open());
  function stop() {
    document.removeEventListener("visibilitychange", look);
    close();
  }

  document.addEventListener("visibilitychange", look);
  if (!document.hidden) open();
  return stop;
}
