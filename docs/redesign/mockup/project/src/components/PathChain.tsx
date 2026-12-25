import type { look, PathId } from "@/data";
import { cn } from "@/lib/utils";
import type { Spot } from "./LightMap";

/** The same path for a narrow screen: one path at a time, light from above. */
export function PathChain({ state: s, path, onOpen }: { state: ReturnType<typeof look>; path: PathId; onOpen: (x: Spot) => void }) {
  const ports = [s.door.p8080 && "8080", s.door.p22 && "22", s.door.p3306 && "3306"].filter(Boolean).join(", ");
  const steps: { spot: Spot; title: string; small: string; on: boolean; data?: boolean }[] =
    path === "public"
      ? [{ spot: "policy", title: "Bucket policy", small: s.isPublic ? "Lets everyone read" : "Private", on: s.isPublic }, { spot: "backups", title: "Payment backups", small: s.isPublic ? "Every file can be read" : "Out of reach this way", on: s.isPublic, data: true }]
      : [{ spot: "server", title: "acme-payments-api-prod", small: s.inside ? `Open to everyone on ${ports}` : "Closed to the internet", on: s.inside }, { spot: "role", title: "Payments API role", small: "Hands its keys to the server", on: s.inside },
          path === "customer" ? { spot: "customer", title: "Customer records", small: s.customer ? "Every file can be read" : "Out of reach", on: s.customer, data: true } : { spot: "backups", title: "Payment backups", small: s.backups ? "Every file can be read" : "Out of reach", on: s.backups, data: true }];
  let lit = true;
  return (
    <ol className="relative grid justify-items-center px-5">
      {steps.map((x) => {
        const arrives = lit; lit = lit && x.on;
        return (
          <li key={x.spot} className="grid w-full max-w-[22rem] justify-items-center">
            <span aria-hidden className={cn("h-12 w-[3px] transition-opacity duration-500", x.data ? "bg-linear-to-b from-beam to-ember" : "bg-beam", arrives ? "opacity-100 shadow-[0_0_22px_7px_rgb(123_58_238/0.55)]" : "opacity-0")} />
            <button type="button" onClick={() => onOpen(x.spot)} className={cn("w-full rounded-[20px] border px-5 py-4 text-left transition-colors duration-500", x.data && lit ? "border-ember/55 bg-[#2a1322]" : x.on ? "border-[rgb(217_204_255/0.3)] bg-[rgb(60_48_110/0.34)]" : "border-fern/50 bg-haze")}>
              <span className="block font-[560]">{x.title}</span><span className={cn("block text-[0.875rem]", x.data && lit ? "text-[#ffb3c8]" : x.on ? "text-[#c4c0da]" : "text-fern")}>{x.small}</span>
            </button>
          </li>
        );
      })}
    </ol>
  );
}
