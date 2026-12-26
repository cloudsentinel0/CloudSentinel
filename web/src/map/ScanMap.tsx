import { useState } from "react";
import type { components } from "../api/types";
import { cn } from "../parts/cn";
import { Pane } from "../parts/Glass";
import { Name } from "../parts/Name";
import { many } from "../parts/numbers";
import { KINDS } from "./words";

export type Thing = components["schemas"]["SeenThing"];
interface Props {
  things: Thing[];
  /** Per kind: how many belong here and don't fit. */
  more: Record<string, number>;
}

const COLUMNS = ["server", "role", "bucket"] as const;
const [WIDE, BOX, TALL] = [1232, 292, 64];
const MOST_GLASS = 10; // the bar is glass too, and a sheet may come

/** What turned up so far, and what belongs to what. No light: nothing is judged before the end. */
export function ScanMap(props: Props) {
  // What is there from the start stands still, so a reload shows the end state at once
  const [first] = useState(() => new Set(props.things.map((thing) => thing.id)));
  return (
    <div className="mt-8">
      <div aria-hidden className="max-lg:hidden">
        <Wide {...props} still={first} />
      </div>
      <div className="lg:sr-only">
        <Tree {...props} />
      </div>
    </div>
  );
}

function Wide({ things, more, still }: Props & { still: Set<string> }) {
  const columns = COLUMNS.map((kind) => ({
    kind,
    here: things.filter((thing) => thing.kind === kind),
    more: more[kind] ?? 0,
  }));
  const rows = Math.max(...columns.map((one) => one.here.length + (one.more ? 1 : 0)));
  const high = Math.max(240, rows * (rows > 4 ? 80 : 100));
  const place = (column: number, row: number) => {
    const { here, more: hidden } = columns[column] ?? { here: [], more: 0 };
    return {
      x: (column * (WIDE - BOX)) / 2,
      y: (high / (here.length + (hidden ? 1 : 0))) * (row + 0.5),
    };
  };
  const at = new Map(
    columns.flatMap(({ here }, c) => here.map((thing, i) => [thing.id, place(c, i)] as const)),
  );
  const box = ({ x, y }: { x: number; y: number }) => ({
    left: `${(x / WIDE) * 100}%`,
    top: y - TALL / 2,
    width: `${(BOX / WIDE) * 100}%`,
    height: TALL,
  });
  const glass = things.filter((thing) => thing.kind !== "bucket").length <= MOST_GLASS;
  return (
    <div className="relative" style={{ height: high }}>
      <svg
        aria-hidden="true"
        viewBox={`0 0 ${WIDE} ${high}`}
        preserveAspectRatio="none"
        className="absolute inset-0 size-full"
      >
        {things.flatMap((thing) =>
          thing.of.map((of) => {
            const [from, to] = [at.get(of), at.get(thing.id)];
            if (!from || !to) return null;
            const [start, half] = [from.x + BOX, (to.x - from.x - BOX) / 2];
            return (
              <path
                key={`${of} ${thing.id}`}
                d={`M${start},${from.y} C${start + half},${from.y} ${to.x - half},${to.y} ${to.x},${to.y}`}
                className={cn("fill-none stroke-beam/25", !still.has(thing.id) && COMES)}
                strokeWidth="1.25"
                vectorEffect="non-scaling-stroke"
              />
            );
          }),
        )}
      </svg>
      {columns.map(({ kind, here, more: hidden }, c) => [
        ...here.map((thing, i) => (
          <div
            key={thing.id}
            className={cn("absolute", !still.has(thing.id) && `${COMES} starting:translate-y-2`)}
            style={box(place(c, i))}
          >
            {kind === "bucket" || (kind === "role" && !glass) ? (
              <div className="flex h-full flex-col justify-center rounded-data border border-line bg-haze px-5">
                <Words thing={thing} small={KINDS[thing.kind][0]} />
              </div>
            ) : (
              <Pane
                data-pane
                radius={20}
                frost={0.55}
                refraction={40}
                style={{ height: TALL, width: "100%" }}
                contentClassName="flex h-full flex-col justify-center px-5"
              >
                <Words thing={thing} small={KINDS[thing.kind][0]} />
              </Pane>
            )}
          </div>
        )),
        hidden > 0 && (
          <p
            key={kind}
            className="absolute flex items-center px-5 text-small text-muted"
            style={box(place(c, here.length))}
          >
            {besides(kind, hidden)}
          </p>
        ),
      ])}
    </div>
  );
}

const COMES = "transition-[opacity,transform] duration-500 starting:opacity-0";

/** On a phone everything stands under the thing it belongs to. A screen reader hears the same on every screen. */
function Tree({ things, more }: Props) {
  const hidden = COLUMNS.flatMap((kind) => (more[kind] ? [besides(kind, more[kind])] : []));
  return (
    <>
      <ul aria-label="Found so far" className="plate overflow-hidden [&>li:first-child>div]:border-t-0">
        {things
          .filter((thing) => !thing.of.length)
          .map((thing) => (
            <Branch key={thing.id} thing={thing} things={things} depth={0} />
          ))}
      </ul>
      {hidden.length > 0 && <p className="mt-3 text-small text-muted">{hidden.join(", ")}</p>}
    </>
  );
}

function Branch({ thing, things, depth }: { thing: Thing; things: Thing[]; depth: number }) {
  const under = things.filter((one) => one.of[0] === thing.id); // once, also if it belongs to several
  const [kind] = KINDS[thing.kind];
  const several = thing.kind === "role" ? `on ${thing.of.length} servers` : `under ${thing.of.length} roles`;
  return (
    <li>
      <div className={cn("border-t border-line py-3 pr-5", ["pl-5", "pl-9", "pl-13"][depth])}>
        <Words thing={thing} small={thing.of.length > 1 ? `${kind}, ${several}` : kind} />
      </div>
      {under.length > 0 && (
        <ul>
          {under.map((one) => (
            <Branch key={one.id} thing={one} things={things} depth={depth + 1} />
          ))}
        </ul>
      )}
    </li>
  );
}

const Words = ({ thing, small }: { thing: Thing; small: string }) => (
  <>
    <span className="block truncate text-[0.9375rem] font-[560] tracking-[-0.01em] [font-stretch:106%]">
      <Name of={thing.name} />
    </span>
    <span className="block text-tiny leading-snug text-soft">{small}</span>
  </>
);

const besides = (kind: (typeof COLUMNS)[number], n: number) => {
  const [, one, more] = KINDS[kind];
  return many(n, `more ${one}`, `more ${more}`);
};
