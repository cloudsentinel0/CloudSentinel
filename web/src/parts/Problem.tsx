import type { ReactNode } from "react";
import { Command } from "./Copy";

/** What happened, and what to do. The words come from the backend: the first sentence is the headline. */
export function Problem(props: {
  what: string;
  next: string;
  command?: string | null | undefined;
  children?: ReactNode;
}) {
  const [, title, rest] = /^(.+?[.?!])\s+(.*)$/s.exec(props.what) ?? [null, props.what, ""];
  return (
    <section className="plate flex flex-wrap items-center gap-x-8 gap-y-4 px-6 py-5">
      <div className="min-w-0 flex-[1_1_20rem]">
        <h2 className="heading text-[1.125rem] break-words text-text">{title?.replace(/\.$/, "")}</h2>
        <p className="mt-0.5 max-w-[66ch] text-[0.9375rem] break-words text-soft">
          {rest} {props.next}
        </p>
      </div>
      {(props.command || props.children) && (
        <div className="flex min-w-0 flex-wrap items-center gap-3">
          {props.command && (
            <div className="min-w-0 max-md:w-full md:w-[25rem]">
              <Command text={props.command} />
            </div>
          )}
          {props.children}
        </div>
      )}
    </section>
  );
}
