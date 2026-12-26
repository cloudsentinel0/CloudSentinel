import { short, visible } from "./names";

/** A name that somebody else wrote. Always text, never HTML, and kept apart from the direction of the text around it. */
export function Name({ of, whole = false }: { of: string; whole?: boolean }) {
  return <bdi translate="no">{whole ? visible(of) : short(of)}</bdi>;
}
