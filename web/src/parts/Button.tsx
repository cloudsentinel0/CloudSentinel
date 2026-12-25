import type { ComponentProps } from "react";
import { cn } from "./cn";

type Props = Omit<ComponentProps<"button">, "type" | "disabled"> & {
  quiet?: boolean;
  /** Grey, and does nothing. It keeps the focus, so a screen reader can say what is missing (`aria-describedby`). */
  waits?: boolean;
};

export function Button({ quiet = false, waits = false, onClick, className, ...rest }: Props) {
  return (
    <button
      type="button"
      aria-disabled={waits || undefined}
      onClick={waits ? undefined : onClick}
      className={cn(
        "h-10 rounded-full px-5 text-small whitespace-nowrap transition-[background-color,transform] duration-150",
        quiet
          ? "border border-edge font-medium hover:bg-beam/5"
          : "bg-violet font-semibold text-white hover:bg-violet-up",
        waits ? "cursor-default bg-off text-dim hover:bg-off" : "active:scale-[0.97]",
        className,
      )}
      {...rest}
    />
  );
}
