import { ChevronRight } from "lucide-react";
import { LightStrip } from "@/components/LightStrip";
import { PATHS, SERVERS } from "@/data";

const TONE = { path: "text-ember", possible: "text-honey", open: "text-beam", closed: "text-fern", quiet: "text-muted" } as const;

export function Overview({ open, coverage }: { open: () => void; coverage: () => void }) {
  return (
    <main className="mx-auto w-[min(76rem,100%-2.5rem)] pt-28 pb-24">
      <h1 className="display text-[clamp(2.4rem,5.4vw,4.35rem)]">One server leads to your data</h1>
      <p className="mt-3 max-w-[64ch] text-[1.0313rem] text-[#c4c0da]">A second one might: one check is missing. Three calls were refused, and each result below says when that matters. <button type="button" onClick={coverage} className="underline decoration-[rgb(217_204_255/0.4)] underline-offset-4 hover:decoration-beam">See what we couldn't read</button></p>
      <ul className="mt-10">
        {SERVERS.map((s) => {
          const go = s.state === "path";
          return (
            <li key={s.name} className="border-t border-line last:border-b">
              <button type="button" disabled={!go} onClick={open} className="group grid w-full grid-cols-[252px_minmax(0,15rem)_minmax(0,1fr)_20px] items-center gap-x-8 py-5 text-left enabled:hover:bg-linear-to-r enabled:hover:from-[rgb(123_58_238/0.16)] enabled:hover:to-transparent max-lg:grid-cols-[1fr_20px] max-lg:gap-y-1.5">
                <LightStrip state={s.state} className="h-11 w-[252px]" />
                <span className="min-w-0 max-lg:col-span-2 max-lg:row-start-2"><span className="block truncate text-[1.0313rem] font-[560]">{s.name}</span><span className="mono block text-muted">{s.id}</span></span>
                <span className="max-lg:col-span-2"><span className={`font-[540] ${TONE[s.state]}`}>{s.title}</span><span className="mt-0.5 block max-w-[62ch] text-[0.9063rem] text-muted">{s.say}</span></span>
                <ChevronRight size={18} aria-hidden className={`text-muted transition-transform group-enabled:group-hover:translate-x-1 max-lg:col-start-2 max-lg:row-start-1 ${go ? "" : "opacity-0"}`} />
              </button>
            </li>
          );
        })}
      </ul>
      <section className="mt-12 grid gap-x-8 gap-y-3 md:grid-cols-[17rem_1fr]">
        <h2 className="heading text-[1.25rem]">Also found, not through a server</h2>
        <ul className="grid gap-2.5 text-[0.9375rem]">
          {PATHS.filter((p) => !p.through).map((p) => <li key={p.id}><span className="font-[540] text-ember">{p.title}.</span> {p.say}</li>)}
        </ul>
      </section>
      <section className="mt-10 grid gap-x-8 gap-y-3 md:grid-cols-[17rem_1fr]">
        <h2 className="heading text-[1.25rem]">Since your last scan on Monday</h2>
        <ul className="grid gap-2.5 text-[0.9375rem]">
          <li><span className="text-ember">New.</span> The way straight to the payment backups. Someone added a public line to the bucket policy.</li>
          <li><span className="text-fern">Closed and checked.</span> The way through old-bastion. The server is stopped.</li>
          <li><span className="text-honey">Not checked again.</span> One way through build-runner. This time the key policy was refused.</li>
        </ul>
      </section>
    </main>
  );
}
