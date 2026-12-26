import { Copy as Icon } from "lucide-react";
import { useEffect, useState } from "react";
import { Button } from "./Button";

/** Copies a text. When the browser says no, the text shows up selected, and the person copies it with the keyboard. */
export function Copy({ text, children }: { text: string; children: string }) {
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
  return (
    <div>
      <Button onClick={() => void copy()} className="flex items-center gap-2">
        <Icon size={15} aria-hidden />
        <span aria-live="polite">{state === "copied" ? "Copied" : children}</span>
      </Button>
      {state === "refused" && (
        <label className="mt-4 grid gap-2 text-small text-soft">
          Your browser doesn’t let this page copy. Press{" "}
          {/Mac/.test(navigator.userAgent) ? "Command" : "Control"} C.
          <textarea
            readOnly
            value={text}
            rows={Math.min(12, text.split("\n").length)}
            ref={(box) => box?.select()}
            className="mono w-full rounded-data border border-edge bg-control p-3 text-text"
          />
        </label>
      )}
    </div>
  );
}
