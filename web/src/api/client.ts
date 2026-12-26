import createClient from "openapi-fetch";
import type { components, paths } from "./types";

export type Problem = components["schemas"]["Problem"];

/** The backend said no, in words that can be shown. */
export class Refused extends Error {
  readonly problem: Problem;

  constructor(problem: Problem) {
    super(problem.code);
    this.problem = problem;
  }
}

/** Nobody answered, or somebody who isn't our backend. The only error that is worth trying again by itself. */
export class NotRunning extends Error {}

export const api = createClient<paths>({
  baseUrl: location.origin,
  fetch: (request) => fetch(request), // looked up at each call, so that tests can answer
});

const listeners = new Set<() => void>();

/** Any call can find out that this page lost its connection: the app is gone, was restarted, or a new link was opened. */
export function whenLost(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

type Call<T> = Promise<{ data?: T; error?: unknown; response: Response }>;

/** `await ask(api.GET("/api/scans"))` gives the data, or raises one of the two errors above. */
export async function ask<T>(call: Call<T>): Promise<T> {
  try {
    return await askQuietly(call);
  } catch (error) {
    const lost = error instanceof NotRunning || (error instanceof Refused && error.problem.code === "locked");
    if (lost) for (const tell of listeners) tell();
    throw error;
  }
}

/** For the session itself, which would otherwise be told what it just found out. */
export async function askQuietly<T>(call: Call<T>): Promise<T> {
  let answer: Awaited<Call<T>>;
  try {
    answer = await call;
  } catch (cause) {
    throw new NotRunning("no answer", { cause });
  }
  if (answer.response.ok) return answer.data as T;
  if (!isProblem(answer.error)) throw new NotRunning(`status ${answer.response.status}`);
  throw new Refused(answer.error);
}

function isProblem(found: unknown): found is Problem {
  return typeof found === "object" && found !== null && "code" in found && "what" in found && "do" in found;
}
