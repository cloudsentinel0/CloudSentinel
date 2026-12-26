import { useNavigate } from "@tanstack/react-router";
import type { ReactNode } from "react";
import { Refused } from "../../api/client";
import { count, type Story } from "../../api/events";
import { type Scan as Line, useScan, useStopScan, useStory } from "../../api/queries";
import { ScanMap } from "../../map/ScanMap";
import { Button } from "../../parts/Button";
import { cn } from "../../parts/cn";
import { few, many } from "../../parts/numbers";
import { Problem } from "../../parts/Problem";
import { found, title } from "./words";

export function Scan({ id }: { id: string }) {
  const scan = useScan(id);
  const { story, lost } = useStory(id);
  const stop = useStopScan();
  const navigate = useNavigate();
  const toStart = (
    <Button quiet onClick={() => void navigate({ to: "/start" })}>
      Scan again
    </Button>
  );

  if (scan.error instanceof Refused) {
    const { what, do: next } = scan.error.problem;
    return (
      <Page title={what.replace(/\.$/, "")} button={toStart}>
        <p className="mt-6 text-soft">{next}</p>
      </Page>
    );
  }
  const { end } = story;
  if (!story.heard)
    return <Page title={scan.data?.status === "running" ? "Signing in" : "Opening the scan"} />;

  const stopping = !end && (stop.isPending || stop.isSuccess);
  const problem = end && "problem" in end ? end.problem : null;
  const now = lost
    ? "Lost the connection to CloudSentinel. Trying again."
    : stopping
      ? "Stopping. Finishing the calls that are on their way."
      : story.slowed
        ? `AWS asked us to slow down. Going on in ${many(Math.ceil(story.slowed), "second")}.`
        : null;
  return (
    <Page
      title={title(story)}
      button={
        end ? (
          <div className="flex flex-wrap gap-3">
            {end.kind !== "done" && toStart}
            {end.kind !== "failed" && scan.data && (
              <Button
                onClick={() => void navigate({ to: "/a/$account/$region/read", params: at(scan.data) })}
              >
                {end.kind === "done" ? "Show what we read" : "Show what we have"}
              </Button>
            )}
          </div>
        ) : (
          <Button quiet waits={stopping} onClick={() => stop.mutate(id)}>
            Stop scan
          </Button>
        )
      }
    >
      {problem && (
        <div className="mt-6">
          <Problem what={problem.what} next={problem.do} command={problem.command} />
        </div>
      )}
      {story.things.length > 0 && <ScanMap things={story.things} more={story.more} />}
      <Rounds story={story} />
      <div className="mt-10 grid max-w-[80ch] gap-1.5 text-small text-muted">
        <Calls story={story} />
        <p>{found(story)}</p>
        <p role="status" className="text-soft">
          {now}
        </p>
      </div>
    </Page>
  );
}

const at = ({ account, region }: Line) => ({ account, region });

function Rounds({ story: { rounds, settling, end } }: { story: Story }) {
  if (!rounds.length) return null;
  const all = rounds.map((round, i) => ({
    name: `Round ${i + 1}`,
    say: `${round.why}. ${many(round.calls, "call")}`,
  }));
  if (settling)
    all.push({ name: "A second look", say: "Reading some settings again, in case they changed meanwhile" });
  return (
    <ol className="mt-10 grid gap-x-6 gap-y-5 md:grid-cols-5">
      {all.map(({ name, say }, i) => {
        const busy = !end && i === all.length - 1;
        return (
          <li
            key={name}
            aria-current={busy ? "step" : undefined}
            className={cn(
              "border-t-2 pt-3 transition-colors duration-500",
              busy ? "border-violet" : "border-beam",
            )}
          >
            <span className="block font-[540]">{name}</span>
            <span className="mt-1 block text-small text-muted">{say}</span>
          </li>
        );
      })}
    </ol>
  );
}

function Calls({ story }: { story: Story }) {
  if (!story.calls) return null;
  const { refused } = count(story);
  return (
    <p>
      {many(story.calls, "call")}
      {story.end ? "" : " so far"}
      {refused > 0 && (
        <>
          , <span className="font-medium text-honey">{few(refused)} refused</span>
        </>
      )}
      . {story.end ? "Everything we read is saved." : "You can leave this page, the scan keeps going."}
    </p>
  );
}

function Page(props: { title: string; button?: ReactNode; children?: ReactNode }) {
  return (
    <main className="mx-auto w-[min(80rem,100%-2.5rem)] pt-24 pb-16">
      <div className="flex flex-wrap items-end justify-between gap-5">
        <h1 aria-live="polite" className="display max-w-[22ch] text-[clamp(2.2rem,4.6vw,3.7rem)]">
          {props.title}
        </h1>
        {props.button}
      </div>
      {props.children}
    </main>
  );
}
