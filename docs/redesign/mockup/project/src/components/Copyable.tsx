import { Check, Copy } from "lucide-react";
import { useState } from "react";

export function CopyButton({ text, label = "Copy", strong = false }: { text: string; label?: string; strong?: boolean }) {
  const [done, setDone] = useState(false);
  const Icon = done ? Check : Copy;
  return (
    <button type="button" onClick={() => { navigator.clipboard?.writeText(text).catch(() => {}); setDone(true); setTimeout(() => setDone(false), 1600); }}
      className={strong ? "flex h-10 items-center gap-2 rounded-full bg-violet px-5 text-[0.875rem] font-semibold whitespace-nowrap transition-[background-color,transform] duration-150 hover:bg-[#8b50f5] active:scale-[0.97]" : "flex h-9 items-center gap-2 rounded-full border border-[rgb(217_204_255/0.22)] px-4 text-[0.8438rem] font-medium whitespace-nowrap transition-transform duration-150 hover:bg-white/5 active:scale-[0.97]"}>
      <Icon size={15} aria-hidden />{done ? "Copied" : label}
    </button>
  );
}

/** One line to paste in the terminal. */
export const Command = ({ text }: { text: string }) => (
  <div className="flex items-center gap-3 rounded-[16px] bg-[#0d0b18] py-1.5 pr-1.5 pl-4">
    <code tabIndex={0} className="mono min-w-0 flex-1 overflow-x-auto whitespace-nowrap">{text}</code><CopyButton text={text} />
  </div>
);
