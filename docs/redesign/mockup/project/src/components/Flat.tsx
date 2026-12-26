import { Select } from "@base-ui/react/select";
import { Tabs } from "@base-ui/react/tabs";
import { Check, ChevronsUpDown } from "lucide-react";
import type { ReactNode } from "react";

/** Controls that sit on glass are solid. Glass on glass turns to mud. */
export function Pick({ label, items, value, set, placeholder, later = [] }: { label: string; items: Record<string, string>; value: string | null; set: (v: string | null) => void; placeholder: string; later?: string[] }) {
  return (
    <div className="grid gap-1.5">
      <span className="pl-1 text-[0.8125rem] text-[#d3cfe6]">{label}</span>
      <Select.Root items={items} value={value} onValueChange={(v) => set(v as string | null)}>
        <Select.Trigger aria-label={label} className="flex h-11 w-full cursor-default items-center justify-between gap-3 rounded-full border border-[rgb(226_214_255/0.2)] bg-[#141122] pr-3.5 pl-4 text-[0.9063rem] font-medium transition-[border-color,transform] duration-150 hover:border-[rgb(226_214_255/0.42)] active:scale-[0.985]">
          <Select.Value placeholder={placeholder} className="truncate data-[placeholder]:text-[#b4b1c9]" />
          <Select.Icon><ChevronsUpDown size={15} className="text-muted" aria-hidden /></Select.Icon>
        </Select.Trigger>
        <Select.Portal>
          <Select.Positioner sideOffset={8} className="z-[60] outline-none" alignItemWithTrigger={false}>
            <Select.Popup className="min-w-[var(--anchor-width)] origin-[var(--transform-origin)] rounded-[20px] border border-[rgb(226_214_255/0.18)] bg-[#17142a] p-1.5 shadow-[0_24px_60px_rgb(2_1_10/0.7)] transition-[opacity,transform] duration-150 data-[ending-style]:scale-[0.97] data-[ending-style]:opacity-0 data-[starting-style]:scale-[0.97] data-[starting-style]:opacity-0">
              {Object.entries(items).map(([k, v]) => (
                <Select.Item key={k} value={k} disabled={later.includes(k)} className="flex cursor-default data-[disabled]:text-muted items-center justify-between gap-6 rounded-[14px] px-3 py-2 text-[0.9063rem] outline-none data-[highlighted]:bg-violet">
                  <Select.ItemText>{v}</Select.ItemText><Select.ItemIndicator><Check size={15} aria-hidden /></Select.ItemIndicator>
                </Select.Item>
              ))}
            </Select.Popup>
          </Select.Positioner>
        </Select.Portal>
      </Select.Root>
    </div>
  );
}

export function Segments({ label, tabs, className }: { label: string; tabs: [string, ReactNode][]; className?: string }) {
  return (
    <Tabs.Root defaultValue={tabs[0]?.[0]} className={className}>
      <Tabs.List aria-label={label} className="relative inline-flex rounded-full bg-[#0d0b18] p-1">
        {tabs.map(([t]) => <Tabs.Tab key={t} value={t} className="relative z-10 h-8 rounded-full px-4 text-[0.8438rem] font-medium text-[#b4b1c9] transition-colors outline-offset-1 data-[active]:text-white">{t}</Tabs.Tab>)}
        <Tabs.Indicator className="absolute top-1 left-0 h-8 w-[var(--active-tab-width)] translate-x-[var(--active-tab-left)] rounded-full bg-[rgb(217_204_255/0.17)] transition-[translate,width] duration-300 ease-out" />
      </Tabs.List>
      {tabs.map(([t, body]) => <Tabs.Panel key={t} value={t} className="pt-3 outline-none">{body}</Tabs.Panel>)}
    </Tabs.Root>
  );
}
