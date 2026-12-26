import { useEffect, useState } from "react";
import { LightMap } from "@/components/LightMap";
import { ScanMap } from "@/components/ScanMap";
import { look } from "@/data";
import { cn } from "@/lib/utils";

const ROUNDS = [
  { title: "Servers and their network", say: "Found 6 servers, 4 subnets and 9 security groups" },
  { title: "Ways in", say: "acme-payments-api-prod answers the internet on three ports" },
  { title: "Roles on those servers", say: "5 roles. Now looking at what each one may touch" },
  { title: "Only what they connect to", say: "2 of 11 buckets, 1 secret, 1 queue" },
  { title: "Who else can open those", say: "Payment backups are open to everyone. One key policy was refused" },
];

export function Scan({ done, stop }: { done: () => void; stop: () => void }) {
  const fixedAt = Number(new URLSearchParams(location.hash.split("?")[1]).get("round") ?? 0);
  const [round, setRound] = useState(fixedAt || 1);
  useEffect(() => { if (fixedAt) return; const t = setInterval(() => setRound((r) => Math.min(r + 1, 6)), 1250); return () => clearInterval(t); }, [fixedAt]);
  const over = round > ROUNDS.length;
  return (
    <main className="pt-24 pb-16">
      <div className="mx-auto flex w-[min(80rem,100%-2.5rem)] flex-wrap items-end justify-between gap-5">
        <h1 className="display text-[clamp(2.2rem,4.6vw,3.7rem)]">{over ? "Done. Three ways to your data" : "Following the connections"}</h1>
        {over ? <button type="button" onClick={done} className="h-10 rounded-full bg-violet px-5 text-[0.875rem] font-semibold hover:bg-[#8b50f5] active:scale-[0.97]">Show the results</button>
          : <button type="button" onClick={stop} className="h-10 rounded-full border border-[rgb(217_204_255/0.22)] px-5 text-[0.875rem] font-medium hover:bg-white/5 active:scale-[0.97]">Stop scan</button>}
      </div>
      {over ? <div className="mt-2 h-[448px] max-md:hidden"><LightMap state={look(new Set())} path={null} onOpen={() => {}} stage={round} /></div> : <ScanMap round={round} />}
      <ol className="mx-auto mt-4 grid w-[min(80rem,100%-2.5rem)] gap-x-6 gap-y-5 md:grid-cols-5">
        {ROUNDS.map((r, i) => {
          const s = i + 1 < round ? "read" : i + 1 === round ? "now" : "next";
          return (
            <li key={r.title} className={cn("border-t-2 pt-3 transition-colors duration-500", s === "read" ? "border-beam" : s === "now" ? "border-violet" : "border-line text-muted")} aria-current={s === "now" ? "step" : undefined}>
              <span className="block font-[540]">{r.title}</span><span className="mt-1 block text-[0.8438rem] text-muted">{s === "next" ? "Waiting" : r.say}</span>
            </li>
          );
        })}
      </ol>
      <p className="mx-auto mt-10 w-[min(80rem,100%-2.5rem)] text-[0.875rem] text-muted">{over ? "144 calls. 141 answered, 3 refused. Each refusal is listed under What we read." : `${[12, 31, 64, 98, 137][round - 1]} calls so far${round > 3 ? ", one refused" : ""}. You can leave this page, the scan keeps going.`}</p>
    </main>
  );
}
