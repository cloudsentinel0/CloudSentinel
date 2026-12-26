import { Check, Copy as Icon } from "lucide-react";
import { useEffect, useState } from "react";
import { Button } from "./Button";
import { cn } from "./cn";

interface Props {
  text: string;
  children: string;
  quiet?: boolean;
}

/** Copies a text. When the browser says no, the text shows up selected, and the person copies it with the keyboard. */
export function Copy({ text, children, quiet = false }: Props) {
  const { state, copy } = useCopy(text);
  return (
    <div>
      <Press {...{ state, copy, quiet }}>{children}</Press>
      {state === "refused" && <Selected text={text} />}
    </div>
  );
}

/** One line to paste in the terminal. */
export function Command({ text }: { text: string }) {
  const { state, copy } = useCopy(text);
  return (
    <div className="min-w-0">
      <div className="flex items-center gap-3 rounded-door bg-well py-1.5 pr-1.5 pl-4">
        <code tabIndex={0} className="mono min-w-0 flex-1 overflow-x-auto whitespace-nowrap text-text">
          {text}
        </code>
        <Press {...{ state, copy }} quiet>
          Copy
        </Press>
      </div>
      {state === "refused" && <Selected text={text} />}
    </div>
  );
}

function useCopy(text: string) {
  const [state, become] = useState<"ready" | "copied" | "refused">("ready");
  useEffect(() => {
    if (state !== "copied") return;
    const timer = setTimeout(() => become("ready"), 1600);
    return () => clearTimeout(timer);
  }, [state]);

  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
      become("copied");
    } catch {
      become("refused");
    }
  }
  return { state, copy };
}

type Pressed = ReturnType<typeof useCopy> & { quiet: boolean; children: string };
function Press({ state, copy, quiet, children }: Pressed) {
  const Sign = state === "copied" ? Check : Icon;
  return (
    <Button
      quiet={quiet}
      onClick={() => void copy()}
      className={cn("flex flex-none items-center gap-2", quiet && "h-9 px-4 text-[0.8438rem]")}
    >
      <Sign size={15} aria-hidden />
      <span aria-live="polite">{state === "copied" ? "Copied" : children}</span>
    </Button>
  );
}

function Selected({ text }: { text: string }) {
  return (
    <label className="mt-4 grid gap-2 text-small text-soft">
      Your browser doesn’t let this page copy. Press {/Mac/.test(navigator.userAgent) ? "Command" : "Control"}{" "}
      C.
      <textarea
        readOnly
        value={text}
        rows={Math.min(12, text.split("\n").length)}
        ref={(box) => box?.select()}
        className="mono w-full rounded-data border border-edge bg-control p-3 text-text"
      />
    </label>
  );
}
