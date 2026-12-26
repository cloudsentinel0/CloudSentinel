import { Tabs } from "@base-ui/react/tabs";
import type { ReactNode } from "react";

/** A few things of the same kind, one shown at a time. */
export function Segments({ label, tabs }: { label: string; tabs: [name: string, body: ReactNode][] }) {
  return (
    <Tabs.Root defaultValue={tabs[0]?.[0]}>
      <Tabs.List aria-label={label} className="relative inline-flex max-w-full rounded-full bg-well p-1">
        {tabs.map(([name]) => (
          <Tabs.Tab
            key={name}
            value={name}
            className="relative z-10 h-8 rounded-full px-4 text-[0.8438rem] font-medium whitespace-nowrap text-dim outline-offset-1 transition-colors max-sm:px-2.5 data-[active]:text-white"
          >
            {name}
          </Tabs.Tab>
        ))}
        <Tabs.Indicator className="absolute top-1 left-0 h-8 w-[var(--active-tab-width)] translate-x-[var(--active-tab-left)] rounded-full bg-beam/15 transition-[translate,width] duration-300 ease-out" />
      </Tabs.List>
      {tabs.map(([name, body]) => (
        <Tabs.Panel key={name} value={name} className="pt-3">
          {body}
        </Tabs.Panel>
      ))}
    </Tabs.Root>
  );
}
