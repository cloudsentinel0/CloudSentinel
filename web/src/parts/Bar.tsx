import type { ReactNode } from "react";
import { Pane } from "./Glass";

/** The floating bar on every page. What stands on it comes from the page around it. */
export function Bar({ children }: { children?: ReactNode }) {
  return (
    <header className="group fixed inset-x-0 top-3 z-50 mx-auto w-[min(76rem,100%-1.5rem)]">
      <Pane
        radius={26}
        refraction={70}
        bezel={14}
        frost={0.5}
        contentClassName="flex h-[54px] items-center gap-3 pr-2 pl-3.5"
      >
        <span className="flex items-center gap-2.5 pr-2">
          <Mark />
          <span className="heading text-[0.9688rem] group-has-[nav]:max-md:sr-only" translate="no">
            CloudSentinel
          </span>
        </span>
        {children}
      </Pane>
    </header>
  );
}

/** Light that meets a pane of glass and splits. */
function Mark() {
  return (
    <svg viewBox="0 0 28 28" className="size-7" fill="none" aria-hidden>
      <rect
        x="11"
        y="3"
        width="6"
        height="22"
        rx="3"
        className="fill-beam/16 stroke-beam/75"
        strokeWidth="1.2"
      />
      <path d="M0 14h14" className="stroke-violet-up" strokeWidth="2.4" />
      <path d="M14 14l12-4M14 14l12 4" className="stroke-beam/85" strokeWidth="1.5" strokeLinecap="round" />
    </svg>
  );
}
