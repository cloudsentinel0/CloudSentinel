import { Refused } from "../../api/client";
import { useScan, useStopScan } from "../../api/queries";
import { Button } from "../../parts/Button";

const SAYS = {
  running: "Following the connections",
  done: "Done",
  partial: "Done, but not complete",
  stopped: "Stopped",
  failed: "The scan failed",
  interrupted: "The scan was cut off",
};

/** The rounds and the live events come with step 9c. */
export function Scan({ id }: { id: string }) {
  const scan = useScan(id);
  const stop = useStopScan();
  if (scan.error instanceof Refused) {
    const { what, do: next } = scan.error.problem;
    return <Page title={what.replace(/\.$/, "")}>{next}</Page>;
  }
  if (!scan.data) return <Page title="Opening the scan" />;
  const { status, region, rounds, calls, problem } = scan.data;
  const count = Object.values(calls).reduce((sum, one) => sum + one, 0);
  return (
    <Page
      title={SAYS[status]}
      button={
        status === "running" ? (
          <Button quiet waits={stop.isPending || stop.isSuccess} onClick={() => stop.mutate(id)}>
            Stop scan
          </Button>
        ) : null
      }
    >
      {problem ? `${problem.what} ${problem.do} ` : null}
      {`${count} calls in ${region}, ${rounds} ${rounds === 1 ? "round" : "rounds"}.`}
      {status === "running" ? " You can leave this page, the scan keeps going." : null}
    </Page>
  );
}

function Page(props: { title: string; button?: React.ReactNode; children?: React.ReactNode }) {
  return (
    <main className="mx-auto w-[min(80rem,100%-2.5rem)] pt-24 pb-16">
      <div className="flex flex-wrap items-end justify-between gap-5">
        <h1 className="display text-[clamp(2.2rem,4.6vw,3.7rem)]">{props.title}</h1>
        {props.button}
      </div>
      <p className="mt-6 text-small text-muted" aria-live="polite">
        {props.children}
      </p>
    </main>
  );
}
