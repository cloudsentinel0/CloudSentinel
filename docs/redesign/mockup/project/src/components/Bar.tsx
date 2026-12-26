import { CircleGauge, ScanEye } from "lucide-react";
import { cn } from "@/lib/utils";
import { Pane } from "./Glass";

export type Screen = "start" | "scan" | "overview" | "server" | "coverage";

const Mark = () => (
  <svg viewBox="0 0 28 28" className="size-7" aria-hidden>
    <defs><linearGradient id="mk" x1="0" x2="1"><stop offset="0" stopColor="#8a54ff" /><stop offset="1" stopColor="#f3eeff" /></linearGradient></defs>
    <rect x="11" y="3" width="6" height="22" rx="3" fill="rgb(217 204 255 / .16)" stroke="rgb(226 214 255 / .75)" strokeWidth="1.2" />
    <path d="M0 14h14" stroke="url(#mk)" strokeWidth="2.4" /><path d="M14 14l12-4M14 14l12 4" stroke="#d9ccff" strokeWidth="1.5" strokeLinecap="round" opacity=".85" />
  </svg>
);

export function Bar({ screen, go }: { screen: Screen; go: (s: Screen) => void }) {
  const tab = (id: Screen, label: string, Icon: typeof ScanEye) => {
    const on = screen === id || (id === "overview" && screen === "server");
    return (
      <button type="button" key={id} onClick={() => go(id)} aria-current={on ? "page" : undefined}
        className={cn("flex h-9 items-center gap-2 rounded-full px-3.5 text-[0.875rem] font-medium transition-colors", on ? "bg-[rgb(217_204_255/0.17)] text-white" : "text-[#c4c0da] hover:text-white")}>
        <Icon size={16} aria-hidden /><span className="max-sm:sr-only">{label}</span>
      </button>
    );
  };
  return (
    <header className="fixed inset-x-0 top-3 z-50 mx-auto w-[min(76rem,100%-1.5rem)]">
      <Pane radius={26} refraction={70} bezel={14} frost={0.5} contentClassName="flex h-[54px] items-center gap-3 pl-3.5 pr-2 has-[>span:last-child]:pr-5">
        <button type="button" onClick={() => go("overview")} className="flex items-center gap-2.5 rounded-full pr-2">
          <Mark /><span className="heading text-[0.9688rem] max-md:sr-only">CloudSentinel</span><span className="rounded-full bg-[rgb(255_194_110/0.16)] px-2 py-0.5 text-[0.75rem] font-medium text-honey">Mockup</span>
        </button>
        <nav aria-label="Main" className="flex items-center gap-0.5">{tab("overview", "Servers", ScanEye)}{tab("coverage", "What we read", CircleGauge)}</nav>
        <span className="ml-auto truncate text-[0.8125rem] text-[#c4c0da] max-md:hidden">{screen === "scan" ? "Reading acme-lab in us-east-1" : screen === "start" ? "Made-up data" : "acme-lab in us-east-1, read 12 minutes ago"}</span>
        {screen !== "start" && screen !== "scan" && <button type="button" onClick={() => go("start")} className="ml-1 h-[38px] rounded-full bg-violet px-4 text-[0.875rem] font-semibold whitespace-nowrap text-white transition-[background-color,transform] duration-150 hover:bg-[#8b50f5] active:scale-[0.97] max-md:ml-auto">Scan again</button>}
      </Pane>
    </header>
  );
}
