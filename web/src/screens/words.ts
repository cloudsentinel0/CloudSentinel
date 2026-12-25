import { few, many } from "../parts/numbers";

/** Stands on the Scan page and on "What we read", so both say the same. */
export const summary = (read: number, missed: number) =>
  missed
    ? `We read ${many(read, "setting")} and missed ${few(missed)}`
    : `We read all ${many(read, "setting")} we asked for`;
