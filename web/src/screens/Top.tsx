import { Link, useNavigate, useParams } from "@tanstack/react-router";
import { CircleGauge } from "lucide-react";
import { useEffect, useState } from "react";
import { type Account, useAccounts } from "../api/queries";
import { Bar } from "../parts/Bar";
import { Button } from "../parts/Button";
import { Name } from "../parts/Name";
import { ago, old } from "../parts/when";

/** The bar, once we are connected: where you are, what is running, and the way to scan again. */
export function Top() {
  const accounts = useAccounts().data ?? [];
  const { account, region, scan } = useParams({ strict: false });
  const navigate = useNavigate();
  const all = accounts.flatMap((one) => one.regions.map((place) => ({ ...place, account: one })));
  const here = all.find((place) => place.account.id === account && place.region === region);
  const running = all.find((place) => place.last_scan.status === "running");
  const place = here ?? all.toSorted((a, b) => (a.last_scan.started_at < b.last_scan.started_at ? 1 : -1))[0];

  return (
    <Bar>
      {place && (
        <nav aria-label="Main">
          <Link
            to="/a/$account/$region/read"
            params={{ account: place.account.id, region: place.region }}
            className="flex h-9 items-center gap-2 rounded-full px-3.5 text-small font-medium text-soft transition-colors hover:text-white aria-[current=page]:bg-beam/17 aria-[current=page]:text-white"
          >
            <CircleGauge size={16} className="shrink-0" aria-hidden />
            <span className="whitespace-nowrap max-[22.5rem]:sr-only">What we read</span>
          </Link>
        </nav>
      )}
      <span className="ml-auto min-w-0 truncate pr-3 text-tiny text-soft max-md:hidden">
        {running ? (
          <Link
            to="/scan/$scan"
            params={{ scan: running.last_scan.id }}
            className="underline-offset-4 hover:underline"
          >
            Reading <Called account={running.account} /> in {running.region}
          </Link>
        ) : (
          here && <ReadAt account={here.account} region={here.region} at={here.last_scan.started_at} />
        )}
      </span>
      {here && !running && !scan && (
        <Button className="h-[38px] px-4 max-md:ml-auto" onClick={() => void navigate({ to: "/start" })}>
          Scan again
        </Button>
      )}
    </Bar>
  );
}

const Called = ({ account }: { account: Account }) => <Name of={account.name ?? account.number} />;

function ReadAt({ account, region, at }: { account: Account; region: string; at: string }) {
  const [now, tick] = useState(Date.now);
  useEffect(() => {
    const timer = setInterval(() => tick(Date.now()), 30_000);
    return () => clearInterval(timer);
  }, []);
  return (
    <>
      <Called account={account} /> in {region},{" "}
      <span className={old(at, now) ? "text-honey" : undefined}>read {ago(at, now)}</span>
    </>
  );
}
