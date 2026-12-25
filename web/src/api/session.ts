import { api, askQuietly, NotRunning, Refused, whenLocked } from "./client";

/** Is this page connected to the app in the terminal? */
export type Session =
  | { kind: "opening" }
  | { kind: "connected" }
  | { kind: "not_running" }
  | { kind: "no_cookies" }
  | { kind: "refused"; what: string; do: string };

const TRY_AGAIN = 3000;

let session: Session = { kind: "opening" };
let code: string | null = null;
let turn = 0; // a newer try makes an older one worthless
const listeners = new Set<() => void>();

export const currentSession = () => session;

export function onSession(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

/** Once, before anything is drawn. */
export function openSession(): void {
  // We look again instead of believing it: the refusal may answer a call from before a new link was opened.
  whenLocked(() => {
    if (session.kind === "connected") void connect();
  });
  // A second link pasted into the same tab only changes the part after the #, so the page isn't loaded again.
  addEventListener("hashchange", () => {
    if (takeCode()) void connect();
  });
  takeCode();
  void connect();
}

/** Out of the address, and out of the browser's history. */
function takeCode(): boolean {
  const found = new URLSearchParams(location.hash.slice(1)).get("code");
  if (found === null) return false;
  code = found;
  history.replaceState(history.state, "", location.pathname + location.search);
  return true;
}

async function connect(): Promise<void> {
  const mine = ++turn;
  const found = await tryOnce();
  if (mine !== turn) return;
  become(found);
  if (found.kind === "not_running") setTimeout(() => mine === turn && void connect(), TRY_AGAIN);
  else code = null;
}

/** A newer link may have come in while this one was on its way. */
function forget(sent: string): void {
  if (code === sent) code = null;
}

async function tryOnce(): Promise<Session> {
  const sent = code;
  let entered = false;
  try {
    if (sent !== null) {
      await askQuietly(api.POST("/api/session", { body: { code: sent } }));
      entered = true;
      forget(sent); // it works once
    }
    await askQuietly(api.GET("/api/scans"));
    return { kind: "connected" };
  } catch (error) {
    if (error instanceof NotRunning) return { kind: "not_running" };
    if (!(error instanceof Refused)) throw error;
    if (entered && error.problem.code === "locked") return { kind: "no_cookies" };
    return { kind: "refused", what: error.problem.what, do: error.problem.do };
  }
}

function become(next: Session): void {
  session = next;
  for (const tell of listeners) tell();
}
