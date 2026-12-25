import { Select } from "@base-ui/react/select";
import { Check, ChevronsUpDown } from "lucide-react";
import type { ReactNode } from "react";

export interface Choice {
  value: string;
  /** What typing jumps to. */
  label: string;
  /** In the list. Without it the label is shown. */
  show?: ReactNode;
  /** In the closed control, where there is less room. */
  brief?: ReactNode;
  small?: string;
  later?: boolean;
}

interface Props {
  label: string;
  choices: Choice[];
  value: string | null;
  set: (value: string) => void;
  placeholder: string;
  shut?: boolean;
}

/** One choice out of a list. Solid, because it stands on glass, and glass on glass turns to mud. */
export function Pick({ label, choices, value, set, placeholder, shut = false }: Props) {
  const chosen = choices.find((one) => one.value === value);
  return (
    <div className="grid min-w-0 gap-1.5">
      <span className="pl-1 text-tiny text-label">{label}</span>
      <Select.Root
        items={choices}
        value={value}
        onValueChange={(next) => next !== null && set(next)}
        disabled={shut}
      >
        <Select.Trigger
          aria-label={label}
          className="flex h-11 w-full cursor-default items-center justify-between gap-3 rounded-full border border-beam/20 bg-control pr-3.5 pl-4 text-[0.9063rem] font-medium transition-[border-color,transform] duration-150 hover:border-beam/45 active:scale-[0.985] data-[disabled]:active:scale-100"
        >
          <Select.Value className="truncate data-[placeholder]:text-dim">
            {() => (chosen ? (chosen.brief ?? chosen.show ?? chosen.label) : placeholder)}
          </Select.Value>
          <Select.Icon>
            <ChevronsUpDown size={15} className="text-muted" aria-hidden />
          </Select.Icon>
        </Select.Trigger>
        <Select.Portal>
          <Select.Positioner sideOffset={8} className="z-[60] outline-none" alignItemWithTrigger={false}>
            <Select.Popup className="popup max-h-[min(24rem,var(--available-height))] max-w-[min(30rem,100vw-2rem)] min-w-[var(--anchor-width)] origin-[var(--transform-origin)] overflow-y-auto rounded-[20px] p-1.5 transition-[opacity,transform] duration-150 data-[ending-style]:scale-[0.97] data-[ending-style]:opacity-0 data-[starting-style]:scale-[0.97] data-[starting-style]:opacity-0">
              {choices.map((one) => (
                <Select.Item
                  key={one.value}
                  value={one.value}
                  label={one.label}
                  disabled={one.later ?? false}
                  className="group flex cursor-default items-center justify-between gap-6 rounded-[14px] px-3 py-2 text-[0.9063rem] outline-none data-[disabled]:text-muted data-[highlighted]:bg-violet"
                >
                  <span className="min-w-0">
                    <Select.ItemText className="block break-words">{one.show ?? one.label}</Select.ItemText>
                    {one.small && (
                      <span className="block text-tiny text-soft group-data-[highlighted]:text-white">
                        {one.small}
                      </span>
                    )}
                  </span>
                  <Select.ItemIndicator>
                    <Check size={15} aria-hidden />
                  </Select.ItemIndicator>
                </Select.Item>
              ))}
            </Select.Popup>
          </Select.Positioner>
        </Select.Portal>
      </Select.Root>
    </div>
  );
}
