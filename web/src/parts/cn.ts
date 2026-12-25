import { type ClassValue, clsx } from "clsx";
import { twMerge } from "tailwind-merge";

/** Joins class names. When two of them say different things about the same property, the last one wins. */
export const cn = (...inputs: ClassValue[]) => twMerge(clsx(inputs));
