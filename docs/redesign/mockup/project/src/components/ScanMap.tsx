import { cn } from "@/lib/utils";
import { Pane } from "./Glass";

/** What turned up so far and what belongs to what. No light: nothing is judged before the end. */
type Thing = { id: string; col: 0 | 1 | 2; name: string; small: string; of?: string; from: number };
const THINGS: Thing[] = [
  { id: "s1", col: 0, name: "acme-payments-api-prod", small: "Server", from: 1 }, { id: "s2", col: 0, name: "build-runner", small: "Server", from: 1 },
  { id: "s3", col: 0, name: "marketing-site", small: "Server", from: 1 }, { id: "s4", col: 0, name: "reporting-worker", small: "Server", from: 1 },
  { id: "r1", col: 1, name: "acme-payments-api-prod-role", small: "Role", of: "s1", from: 3 }, { id: "r2", col: 1, name: "build-runner-role", small: "Role", of: "s2", from: 3 }, { id: "r4", col: 1, name: "reporting-role", small: "Role", of: "s4", from: 3 },
  { id: "d1", col: 2, name: "acme-customer-records", small: "Bucket", of: "r1", from: 4 }, { id: "d2", col: 2, name: "acme-payment-backups", small: "Bucket", of: "r1", from: 4 },
  { id: "d3", col: 2, name: "build-secrets", small: "Secret", of: "r2", from: 4 }, { id: "d4", col: 2, name: "sales", small: "Database", of: "r4", from: 4 },
];
const W = 1232, H = 400, BOX = 292, TALL = 64;
const X = [0, (W - BOX) / 2, W - BOX] as const;
const place = (() => { const at = new Map<string, { x: number; y: number }>(); for (const c of [0, 1, 2] as const) { const mine = THINGS.filter((t) => t.col === c); const gap = H / mine.length; mine.forEach((t, i) => at.set(t.id, { x: X[c], y: gap * (i + 0.5) })); } return at; })();

/** On a phone everything stands under the thing it belongs to. */
const tree = (all: Thing[], of?: string): Thing[] => all.filter((t) => t.of === of).flatMap((t) => [t, ...tree(all, t.id)]);

export function ScanMap({ round }: { round: number }) {
  const seen = THINGS.filter((t) => t.from <= round);
  return (
    <div className="mx-auto mt-8 w-[min(80rem,100%-2.5rem)]">
      <div className="relative max-lg:hidden" style={{ height: H }}>
        <svg viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" className="absolute inset-0 size-full" aria-hidden>
          {seen.filter((t) => t.of).map((t) => { const a = place.get(t.of as string); const b = place.get(t.id); if (!a || !b) return null; const s = a.x + BOX, m = (b.x - s) / 2; return <path key={t.id} d={`M${s},${a.y} C${s + m},${a.y} ${b.x - m},${b.y} ${b.x},${b.y}`} fill="none" stroke="rgb(217 204 255 / 0.26)" strokeWidth="1.25" vectorEffect="non-scaling-stroke" />; })}
        </svg>
        {seen.map((t) => { const p = place.get(t.id); if (!p) return null; return (
          <div key={t.id} className="absolute transition-[opacity,transform] duration-500 starting:translate-y-2 starting:opacity-0" style={{ left: `${(p.x / W) * 100}%`, top: p.y - TALL / 2, width: `${(BOX / W) * 100}%`, height: TALL }}>
            {t.col === 2 ? <div className="flex h-full flex-col justify-center rounded-[18px] border border-line bg-haze px-5"><Words {...t} /></div>
              : <Pane radius={20} frost={0.55} refraction={40} style={{ height: TALL, width: "100%" }} contentClassName="flex h-full flex-col justify-center px-5"><Words {...t} /></Pane>}
          </div>); })}
      </div>
      <ul className="plate divide-y divide-line lg:hidden">{tree(seen).map((t) => <li key={t.id} className={cn("px-5 py-3", t.col === 1 && "pl-9", t.col === 2 && "pl-13")}><Words {...t} /></li>)}</ul>
    </div>
  );
}
const Words = ({ name, small }: Thing) => <><span className="truncate text-[0.9375rem] font-[560] [font-stretch:106%] tracking-[-0.01em]">{name}</span><span className="block text-[0.8125rem] leading-snug text-[#c4c0da]">{small}</span></>;
