import { type Edge, type EdgeProps, Handle, type Node, type NodeProps, Position, ReactFlow } from "@xyflow/react";
import { motion, useReducedMotion } from "motion/react";
import { memo, useMemo } from "react";
import { look, type PathId } from "@/data";
import { cn } from "@/lib/utils";
import { Pane } from "./Glass";

type Look = ReturnType<typeof look>;
export type Spot = "p8080" | "p22" | "p3306" | "lb" | "policy" | "server" | "role" | "customer" | "backups";

type PaneData = { kind: "door" | "thing" | "data"; title: string; small: string; mono?: boolean; lit: boolean; shut?: boolean; dim: boolean; w: number; h: number; hidden: boolean };
type BeamData = { d: string; on: boolean; dim: boolean; step: number; strong: boolean; ember?: [number, number] };

const BOX: Record<Spot, { x: number; y: number; w: number; h: number }> = {
  p8080: { x: 166, y: 48, w: 204, h: 54 }, p22: { x: 166, y: 126, w: 204, h: 54 }, p3306: { x: 166, y: 204, w: 204, h: 54 },
  lb: { x: 166, y: 282, w: 204, h: 54 }, policy: { x: 466, y: 372, w: 236, h: 54 },
  server: { x: 466, y: 126, w: 236, h: 112 }, role: { x: 772, y: 126, w: 222, h: 112 },
  customer: { x: 1070, y: 70, w: 226, h: 92 }, backups: { x: 1070, y: 300, w: 226, h: 92 },
};
/** Where the beam crosses each kind of pane. Server and role keep their words above the light. */
const RISE = { door: 0.5, thing: 0.7, data: 0.5 };
const mid = (s: Spot) => ({ x: BOX[s].x + BOX[s].w / 2, y: BOX[s].y });
const curve = (a: { x: number; y: number }, b: { x: number; y: number }) => {
  const k = Math.max(50, (b.x - a.x) * 0.5);
  return `M${a.x},${a.y} C${a.x + k},${a.y} ${b.x - k},${b.y} ${b.x},${b.y}`;
};
const FAR = -1600;

const PaneNode = memo(({ data: n }: NodeProps<Node<PaneData>>) => {
  const box = { width: n.w, height: n.h };
  const text = (
    <span className={cn("flex min-w-0 flex-col transition-opacity duration-300", n.dim && "opacity-45")}>
      <span className={cn("truncate text-[0.9375rem] font-[560] [font-stretch:106%] tracking-[-0.01em]", !n.lit && !n.shut && "text-muted")}>{n.title}</span>
      <span className={cn("truncate text-[0.8125rem] leading-snug", n.mono && "mono", n.shut ? "text-fern" : n.kind === "data" && n.lit ? "text-[#ffb3c8]" : "text-[#c4c0da]")}>{n.small}</span>
    </span>
  );
  return (
    <motion.div initial={false} animate={{ opacity: n.hidden ? 0 : 1, scale: n.hidden ? 0.96 : 1 }} transition={{ type: "spring", bounce: 0, duration: 0.45 }} style={box}>
      {/* The map only draws a beam between nodes that have connection points. */}
      <Handle type="target" position={Position.Left} isConnectable={false} className="!pointer-events-none !opacity-0" />
      <Handle type="source" position={Position.Right} isConnectable={false} className="!pointer-events-none !opacity-0" />
      {n.kind === "data" ? (
        <div style={box} className={cn("pane relative flex items-center overflow-hidden rounded-[18px] border px-5 transition-[background-color,border-color,box-shadow] duration-500",
          n.lit && !n.dim ? "border-[#ff6a92]/55 bg-[#2a1322] shadow-[-18px_0_60px_-12px_rgb(255_106_146/0.55)]" : n.lit ? "border-[#ff6a92]/25 bg-[#1c111c]" : "border-line bg-haze")}>
          <span aria-hidden className={cn("absolute inset-y-0 left-0 w-[3px] transition-colors duration-500", n.lit ? "bg-ember" : "bg-line")} />
          {text}
        </div>
      ) : (
        <Pane className="pane" style={box} contentClassName={cn("flex h-full w-full px-5", n.kind === "thing" ? "items-start pt-3.5" : "items-center")} radius={n.kind === "door" ? 16 : 22} frost={n.shut ? 0.7 : 0.4}>
          {n.shut && <span aria-hidden className="absolute inset-y-2.5 left-0 w-[3px] rounded-full bg-fern shadow-[0_0_18px_2px_rgb(98_224_184/0.6)]" />}
          {text}
        </Pane>
      )}
    </motion.div>
  );
});
PaneNode.displayName = "PaneNode";

const Beam = memo(({ id, data: b }: EdgeProps<Edge<BeamData>>) => {
  const still = useReducedMotion();
  if (!b) return null;
  const at = { pathLength: 1, strokeDasharray: "1 1" };
  // Light that is cut off runs out at the far end. Light that is let in arrives from the near end.
  const run = { initial: { strokeDashoffset: still ? 0 : 1 }, animate: { strokeDashoffset: b.on ? 0 : -1 }, transition: { duration: still ? 0 : 0.5, delay: still ? 0 : b.step * 0.16, ease: [0.3, 0, 0.2, 1] as const } };
  const ink = b.ember ? `url(#${id}-e)` : undefined;
  return (
    <g style={{ opacity: b.dim ? 0.2 : 1, transition: "opacity 320ms" }}>
      {b.ember && (
        <linearGradient id={`${id}-e`} gradientUnits="userSpaceOnUse" x1={b.ember[0]} x2={b.ember[1]} y1="0" y2="0"><stop offset="0" stopColor="#d9ccff" /><stop offset="1" stopColor="#ff6a92" /></linearGradient>
      )}
      {(["glow", "halo", "body", "core"] as const).map((l) => (
        <motion.path key={l} d={b.d} className={`beam beam-${l}`} {...at} {...run} style={ink && l !== "glow" ? { stroke: ink } : undefined} />
      ))}
      {b.on && b.strong && <path d={b.d} className="beam beam-dust" />}
    </g>
  );
});
Beam.displayName = "Beam";

const nodeTypes = { pane: PaneNode };
const edgeTypes = { beam: Beam };

/** Which beams belong to which path. */
const ON_PATH: Record<PathId, Spot[]> = { customer: ["p8080", "p22", "p3306", "server", "role", "customer"], backups: ["p8080", "p22", "p3306", "server", "role", "backups"], public: ["policy", "backups"] };

export function LightMap({ state: s, path, onOpen, stage = 9 }: { state: Look; path: PathId | null; onOpen: (s: Spot) => void; stage?: number }) {
  const nodes = useMemo<Node<PaneData>[]>(() => {
    const make = (id: Spot, from: number, d: Omit<PaneData, "w" | "h" | "dim" | "hidden">): Node<PaneData> => {
      const b = BOX[id];
      return { id, type: "pane", position: { x: b.x, y: b.y - b.h * RISE[d.kind] }, width: b.w, height: b.h, ariaLabel: `${d.title}, ${d.small}`,
        data: { ...d, w: b.w, h: b.h, hidden: stage < from, dim: stage >= from && path !== null && !ON_PATH[path].includes(id) } };
    };
    const door = (id: "p8080" | "p22" | "p3306", title: string, what = "") => make(id, 2, { kind: "door", title, small: what + (s.door[id] ? (what ? "open to everyone" : "Open to everyone") : what ? "closed" : "Closed"), lit: s.door[id], shut: !s.door[id] });
    return [
      door("p8080", "Port 8080"), door("p22", "Port 22", "SSH, "), door("p3306", "Port 3306", "MySQL, "),
      make("lb", 2, { kind: "door", title: "Load balancer", small: "Closed on port 80", lit: false, shut: true }),
      make("server", 1, { kind: "thing", title: "acme-payments-api-prod", small: "Server at 203.0.113.10", lit: s.inside }),
      make("role", 3, { kind: "thing", title: "Payments API role", small: "Hands its keys to the server", lit: s.inside }),
      make("policy", 5, { kind: "door", title: "Bucket policy", small: s.isPublic ? "Lets everyone read" : "Private", lit: s.isPublic, shut: !s.isPublic }),
      make("customer", 4, { kind: "data", title: "Customer records", small: s.customer ? "Every file can be read" : "Out of reach", lit: s.customer }),
      make("backups", 4, { kind: "data", title: "Payment backups", small: s.backups || s.isPublic ? "Every file can be read" : "Out of reach", lit: s.backups || s.isPublic }),
    ];
  }, [s, path, stage]);

  const edges = useMemo<Edge<BeamData>[]>(() => {
    const beam = (id: string, a: Spot | null, b: Spot, on: boolean, step: number, from: number, paths: PathId[], ember = false): Edge<BeamData> => {
      const end = a === null && !on ? { x: BOX[b].x + 2, y: BOX[b].y } : ember ? { x: BOX[b].x + 3, y: BOX[b].y } : mid(b);
      const start = a === null ? { x: FAR, y: BOX[b].y } : mid(a);
      const lit = a === null ? true : on;
      return { id, source: a ?? b, target: b, type: "beam", focusable: false, selectable: false,
        data: { d: a === null ? `M${start.x},${start.y} L${end.x},${end.y}` : curve(start, end), on: lit && stage >= from, step, strong: lit && path !== null && paths.includes(path),
          dim: path !== null && !paths.includes(path), ...(ember ? { ember: [start.x + 120, end.x] as [number, number] } : {}) } };
    };
    const via: PathId[] = ["customer", "backups"];
    return [
      beam("n1", null, "p8080", s.door.p8080, 0, 2, via), beam("n2", null, "p22", s.door.p22, 0, 2, via), beam("n3", null, "p3306", s.door.p3306, 0, 2, via),
      beam("n4", null, "lb", false, 0, 2, []), beam("n5", null, "policy", s.isPublic, 0, 5, ["public"]),
      beam("d1", "p8080", "server", s.door.p8080, 1, 2, via), beam("d2", "p22", "server", s.door.p22, 1, 2, via), beam("d3", "p3306", "server", s.door.p3306, 1, 2, via),
      beam("r", "server", "role", s.inside, 2, 3, via), beam("c", "role", "customer", s.customer, 3, 4, ["customer"], true), beam("b", "role", "backups", s.backups, 3, 4, ["backups"], true),
      beam("p", "policy", "backups", s.isPublic, 2, 5, ["public"], true),
    ];
  }, [s, path, stage]);

  return (
    <ReactFlow nodes={nodes} edges={edges} nodeTypes={nodeTypes} edgeTypes={edgeTypes} onNodeClick={(_, n) => onOpen(n.id as Spot)} onNodesChange={() => {}}
      onKeyDown={(e) => { const id = (e.target as HTMLElement).closest(".react-flow__node")?.getAttribute("data-id"); if (id && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); onOpen(id as Spot); } }}
      fitView fitViewOptions={{ padding: { left: "24px", right: "24px", top: "8px", bottom: "8px" }, maxZoom: 1.12 }} minZoom={0.4} maxZoom={1.8}
      nodesDraggable={false} nodesConnectable={false} elementsSelectable={false} zoomOnScroll={false} preventScrolling={false} panOnDrag proOptions={{ hideAttribution: true }}
      aria-label="Map of the ways in, the server and what is behind it" />
  );
}
