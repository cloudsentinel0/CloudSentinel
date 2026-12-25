import type { ReactNode } from "react";

/** What happened, and what to do. The words come from the backend. */
export function Problem(props: {
  what: string;
  next: ReactNode;
  command?: string | null | undefined;
  children?: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-x-8 gap-y-3">
      <p className="max-w-[66ch]">
        <span className="block font-medium text-text">{props.what}</span>
        {props.next}
        {props.command && <code className="mono mt-1 block break-all text-text">{props.command}</code>}
      </p>
      {props.children}
    </div>
  );
}
