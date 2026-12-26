import type { State } from "@/data";

/** One server at a glance: how far the light gets. Door, server, what is behind it. */
export function LightStrip({ state, className }: { state: State; className?: string }) {
  const end = { path: 224, open: 118, possible: 224, closed: 41, quiet: 0 }[state];
  const words = { path: "Light goes through to the data", open: "Light gets in and finds nothing", possible: "Light may go through, one check is missing", closed: "Light stops at the door", quiet: "No light" }[state];
  const pane = (x: number, w: number, shut = false) => (
    <rect x={x} y={shut ? 6 : 8} width={w} height={shut ? 32 : 28} rx={shut ? 2.5 : 7} fill={shut ? "#62e0b8" : "rgb(190 170 255 / 0.1)"} stroke={shut ? "none" : "rgb(217 204 255 / 0.32)"} />
  );
  const id = `strip-${state}`;
  return (
    <svg viewBox="0 0 252 44" role="img" aria-label={words} className={className}>
      <defs><linearGradient id={id} gradientUnits="userSpaceOnUse" x1="0" x2="224" y1="0" y2="0"><stop offset="0" stopColor="#8a54ff" stopOpacity="0" /><stop offset=".2" stopColor="#d9ccff" /><stop offset=".7" stopColor="#d9ccff" /><stop offset="1" stopColor={state === "path" ? "#ff6a92" : state === "possible" ? "#ffc26e" : "#d9ccff"} /></linearGradient></defs>
      {end > 0 && (["12 .1", "6 .3", "2 1"] as const).map((l) => {
        const [w, o] = l.split(" ");
        return <line key={l} x1="0" x2={state === "possible" ? 150 : end} y1="22" y2="22.01" stroke={`url(#${id})`} strokeWidth={w} opacity={o} />;
      })}
      {state === "possible" && <line x1="156" x2="222" y1="22" y2="22.01" stroke="#ffc26e" strokeWidth="2" strokeDasharray="3 6" />}
      {pane(41, state === "closed" ? 5 : 8, state === "closed")}
      {pane(90, 56)}
      {state === "path" || state === "possible" || state === "closed"
        ? <circle cx="232" cy="22" r="7" fill={state === "path" ? "#ff6a92" : state === "possible" ? "#3a2c1c" : "#262338"} stroke={state === "possible" ? "#ffc26e" : state === "closed" ? "rgb(217 204 255 / 0.4)" : "none"} strokeWidth="1.5" strokeDasharray={state === "possible" ? "2 3" : undefined} />
        : null}
    </svg>
  );
}
