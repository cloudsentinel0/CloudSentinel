import type { ReactNode } from "react";
import { Refused } from "../../api/client";
import { type Coverage, useAccounts, useCoverage } from "../../api/queries";
import { Button } from "../../parts/Button";
import { Copy } from "../../parts/Copy";
import { visible } from "../../parts/names";
import { type Access, SetUpAccess } from "../Access";
import { almostNothing, headline, missedHow, policy, UNFINISHED } from "./words";

export function Read({ account, region, access }: { account: string; region: string; access: Access }) {
  const coverage = useCoverage(account, region);
  const last = useAccounts()
    .data?.find((one) => one.id === account)
    ?.regions.find((one) => one.region === region)?.last_scan;

  if (coverage.error instanceof Refused) {
    const { what, do: next } = coverage.error.problem;
    return <Page title={what.replace(/\.$/, "")}>{next}</Page>;
  }
  if (!coverage.data) return null;
  const { calls, not_read: gaps, missing_permissions: missing } = coverage.data;
  const unfinished = last && UNFINISHED[last.status];
  return (
    <Page
      title={headline(coverage.data)}
      below={
        <div
          className={
            gaps.length ? "mt-10 grid gap-x-14 gap-y-12 lg:grid-cols-[1fr_1.05fr]" : "mt-10 max-w-[46rem]"
          }
        >
          {gaps.length > 0 && (
            <section>
              <h2 className="heading text-title">What we couldn’t read</h2>
              <Gaps gaps={gaps} />
              {missing.length > 0 && <Copy text={policy(missing)}>Copy the missing permissions</Copy>}
            </section>
          )}
          <Table calls={calls} />
        </div>
      }
    >
      {unfinished && <span className="block text-honey">{unfinished}</span>}
      {almostNothing(coverage.data) && (
        <span className="mb-4 block">
          This sign-in may not read this account.
          <Button quiet className="mt-3 block text-text" onClick={() => access.set(true)}>
            Set up read access
          </Button>
          <SetUpAccess {...access} number={account.split(":")[1]} region={region} />
        </span>
      )}
      {missedHow(coverage.data)} This is about {region} and what belongs to the whole account. No other region
      was looked at.
    </Page>
  );
}

function Gaps({ gaps }: { gaps: Coverage["not_read"] }) {
  return (
    <ul className="mt-4 mb-6 grid gap-5">
      {gaps.map((gap) => (
        <li key={gap.what + gap.cause} className="min-w-0 border-l-2 border-honey/70 pl-4">
          <bdi className="block font-[540] break-words">{visible(gap.what)}</bdi>
          <span className="mt-0.5 block text-small text-muted">{gap.cause}</span>
          {gap.permission && (
            <code className="mono mt-1.5 block break-words text-honey">{gap.permission}</code>
          )}
        </li>
      ))}
    </ul>
  );
}

function Table({ calls }: { calls: Coverage["calls"] }) {
  return (
    <section className="plate self-start overflow-hidden">
      <table className="w-full text-left text-[0.9063rem]">
        <thead className="text-tiny text-muted">
          <tr>
            <th scope="col" className="px-5 pt-5 pb-2 font-medium sm:px-6">
              Read from
            </th>
            <th scope="col" className="px-3 pt-5 pb-2 text-right font-medium">
              Answered
            </th>
            <th scope="col" className="px-5 pt-5 pb-2 text-right font-medium sm:px-6">
              Missed
            </th>
          </tr>
        </thead>
        <tbody>
          {calls.map((line) => (
            <tr key={line.group} className="border-t border-line align-top">
              <td className="px-5 py-3 sm:px-6">
                <span className="font-[540]">{line.group}</span>
                <span className="block text-tiny text-muted">{line.say}</span>
              </td>
              <td className="px-3 py-3 text-right tabular-nums">{line.answered.toLocaleString("en-US")}</td>
              <td
                className={`px-5 py-3 text-right tabular-nums sm:px-6 ${line.missed ? "font-semibold text-honey" : "text-muted"}`}
              >
                {line.missed.toLocaleString("en-US")}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}

function Page({ title, children, below }: { title: string; children: ReactNode; below?: ReactNode }) {
  return (
    <main className="mx-auto w-[min(76rem,100%-2.5rem)] pt-28 pb-24">
      <h1 className="display text-[clamp(2.4rem,5.4vw,4.35rem)]">{title}</h1>
      <p className="mt-3 max-w-[64ch] text-soft">{children}</p>
      {below}
    </main>
  );
}
