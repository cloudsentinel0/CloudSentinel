import { Switch } from "@base-ui/react/switch";
import { ChevronLeft } from "lucide-react";
import { useMemo, useState } from "react";
import { LightMap, type Spot } from "@/components/LightMap";
import { PathChain } from "@/components/PathChain";
import { StepSheet } from "@/components/StepSheet";
import { FIXES, type FixId, look, PATHS, type PathId } from "@/data";
import { cn } from "@/lib/utils";

const NONE: ReadonlySet<FixId> = new Set();
const HEAD = ["No way left through this server", "One way left to your data", "Two ways to your data"];
/** Only ways through this server count for its title. The rest stands below, under its own heading. */
const LISTS = [{ id: "ways", title: "The ways in", paths: PATHS.filter((p) => p.through) }, { id: "also", title: "Also found, not through this server", paths: PATHS.filter((p) => !p.through) }];

export function Server({ back }: { back: () => void }) {
  const q = new URLSearchParams(location.hash.split("?")[1]);
  const [fixed, setFixed] = useState<ReadonlySet<FixId>>(() => new Set((q.get("fix")?.split(",").filter(Boolean) ?? []) as FixId[]));
  const [path, setPath] = useState<PathId | null>((q.get("path") as PathId) ?? null);
  const [spot, setSpot] = useState<Spot | null>((q.get("sheet") as Spot) ?? null);
  const now = useMemo(() => look(fixed), [fixed]);
  const through = PATHS.filter((p) => p.through && now.open.includes(p.id)).length;
  const closes = (ids: FixId[]) => 3 - look(new Set(ids)).open.length;
  const isOn = (ids: FixId[]) => ids.every((i) => fixed.has(i));
  const flip = (ids: FixId[]) => setFixed((f) => { const n = new Set(f); const on = ids.every((i) => n.has(i)); for (const i of ids) on ? n.delete(i) : n.add(i); return n; });
  return (
    <main className="pt-24 pb-24">
      <div className="mx-auto w-[min(80rem,100%-2.5rem)]">
        <button type="button" onClick={back} className="-ml-2 flex items-center gap-1 rounded-full py-1 pr-3 pl-1 text-[0.875rem] text-muted hover:text-text"><ChevronLeft size={17} aria-hidden />All servers</button>
        <h1 className="display mt-2 text-[clamp(2.4rem,5.4vw,4.35rem)]" aria-live="polite">{now.open.length === 0 ? "No way left to your data" : HEAD[through]}</h1>
        <p className="mt-2 max-w-[66ch] text-[1.0313rem] text-[#c4c0da]">
          {fixed.size === 0 ? "acme-payments-api-prod is open to the internet on three ports, and its role can read two buckets. One of those buckets is open to everyone even without the server." : now.open.length === 0 ? "With these changes the light stops everywhere. Nothing in AWS has changed yet." : through === 0 ? "The payment backups are still open to everyone, without this server. This is a trial on our saved copy." : "This is a trial on our saved copy. Nothing in AWS has changed yet."}
        </p>
      </div>
      <div className="mt-1 h-[448px] max-md:hidden"><LightMap state={now} path={path} onOpen={setSpot} /></div>
      <div className="mt-6 md:hidden"><PathChain state={now} path={path ?? "customer"} onOpen={setSpot} /></div>
      <div className="mx-auto mt-3 grid w-[min(80rem,100%-2.5rem)] gap-x-12 gap-y-10 lg:grid-cols-[1fr_1.02fr] max-md:mt-9">
        <div>
          {LISTS.map((l) => (
          <section key={l.id} aria-labelledby={l.id} className="not-first:mt-6">
          <h2 id={l.id} className="heading text-[1.25rem]">{l.title}</h2>
          <ul className="mt-3 grid gap-1">
            {l.paths.map((p) => {
              const open = now.open.includes(p.id); const on = path === p.id;
              return (
                <li key={p.id}>
                  <button type="button" aria-pressed={on} onClick={() => setPath(on ? null : p.id)} className={cn("-mx-4 grid w-[calc(100%+2rem)] grid-cols-[1fr_auto] gap-x-4 rounded-2xl px-4 py-3 text-left transition-colors", on ? "bg-[rgb(123_58_238/0.2)]" : "hover:bg-white/[0.035]")}>
                    <span className={cn("font-[540]", !open && "text-muted line-through decoration-fern/70")}>{p.title}</span>
                    <span className={cn("text-[0.875rem] font-medium", !open ? "text-fern" : p.severity === "Critical" ? "text-ember" : "text-[#ffb08a]")}>{open ? p.severity : "Closed"}</span>
                    <span className="col-span-2 mt-0.5 text-[0.875rem] text-muted">{p.say}</span>
                  </button>
                </li>
              );
            })}
          </ul>
          </section>
          ))}
          <p className="mt-4 max-w-[58ch] text-[0.8125rem] text-muted">Organization limits weren't checked: the profile isn't allowed to read them. They could only close ways, not open new ones.</p>
        </div>
        <section aria-labelledby="fixes" className="plate p-6 pb-4">
          <h2 id="fixes" className="heading text-[1.25rem]">Try a fix before you make it</h2>
          <ul className="mt-2">
            {FIXES.map((f) => {
              const n = closes(f.ids); const id = f.ids.join("-");
              return (
                <li key={id} className="grid grid-cols-[1fr_auto] items-start gap-x-5 border-t border-line py-3.5 first:border-t-0">
                  <label htmlFor={id} className="min-w-0"><span className="font-[540]">{f.title}</span><span className={cn("ml-2.5 text-[0.875rem] whitespace-nowrap", n ? "text-fern" : "text-honey")}>{n ? `closes ${n} of 3` : "closes none"}</span><span className="mt-0.5 block text-[0.875rem] text-muted">{f.note}</span></label>
                  <Switch.Root id={id} checked={isOn(f.ids)} onCheckedChange={() => flip(f.ids)} className="mt-0.5 flex h-[26px] w-[46px] shrink-0 items-center rounded-full bg-[rgb(150_140_190/0.28)] p-[3px] transition-colors duration-200 data-[checked]:bg-violet">
                    <Switch.Thumb className="size-5 rounded-full bg-white shadow transition-transform duration-250 ease-out data-[checked]:translate-x-5" />
                  </Switch.Root>
                </li>
              );
            })}
          </ul>
        </section>
      </div>
      <StepSheet spot={spot} onClose={() => setSpot(null)} closes={closes} tried={spot !== null && fixed !== NONE && false} onTry={(ids) => { flip(ids); setSpot(null); scrollTo({ top: 0, behavior: "smooth" }); }} />
    </main>
  );
}
