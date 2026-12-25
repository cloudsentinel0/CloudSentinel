import { QueryClient, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { api, ask } from "./client";
import { follow, NOTHING_YET } from "./events";
import type { components } from "./types";

type Shapes = components["schemas"];
export type Profile = Shapes["ProfileLine"];
export type Checked = Shapes["CheckOut"];
export type Scan = Shapes["ScanLine"];
export type Account = Shapes["AccountLine"];
export type Coverage = Shapes["Coverage"];

/** Nothing is asked twice by itself. A lost connection is the business of session.ts. */
export const newQueryClient = () =>
  new QueryClient({
    defaultOptions: {
      queries: { retry: false, refetchOnWindowFocus: false, networkMode: "always" },
      mutations: { networkMode: "always" },
    },
  });

/** Reads files on this computer, not AWS. */
export const useProfiles = () =>
  useQuery({ queryKey: ["profiles"], queryFn: () => ask(api.GET("/api/profiles")) });

/** Asks AWS who a profile is, so only after somebody chose it. The answer belongs to that profile, however late it comes. */
export const useCheck = (profile: Profile | null) =>
  useQuery({
    queryKey: ["check", profile?.name],
    enabled: profile !== null,
    staleTime: Number.POSITIVE_INFINITY,
    queryFn: () =>
      ask(
        api.POST("/api/check", {
          body: { profile: profile?.name ?? "", region: profile?.region ?? "us-east-1" },
        }),
      ),
  });

export function useStartScan() {
  const queries = useQueryClient();
  return useMutation({
    mutationFn: (body: Shapes["ScanIn"]) => ask(api.POST("/api/scans", { body })),
    onSuccess: () => queries.invalidateQueries({ queryKey: ["accounts"] }),
  });
}

export const allAccounts = () => ask(api.GET("/api/accounts"));

/** Every scanned account, the newest scan first. Asked again every three seconds, but only while one is running. */
export const useAccounts = () =>
  useQuery({
    queryKey: ["accounts"],
    queryFn: allAccounts,
    refetchInterval: ({ state }) =>
      state.data?.some((one) => one.regions.some((place) => place.last_scan.status === "running"))
        ? 3000
        : false,
  });

export const useCoverage = (account: string, region: string) =>
  useQuery({
    queryKey: ["coverage", account, region],
    queryFn: () =>
      ask(api.GET("/api/accounts/{account}/coverage", { params: { path: { account }, query: { region } } })),
  });

export const useStopScan = () =>
  useMutation({
    mutationFn: (scan: string) => ask(api.POST("/api/scans/{scan}/stop", { params: { path: { scan } } })),
  });

export const useScan = (scan: string) =>
  useQuery({
    queryKey: ["scan", scan],
    queryFn: () => ask(api.GET("/api/scans/{scan}", { params: { path: { scan } } })),
  });

/** The live events of a scan. When they stop coming, asking for the scan says why. */
export function useStory(scan: string) {
  const [now, become] = useState({ story: NOTHING_YET, lost: false });
  const queries = useQueryClient();
  useEffect(() => {
    const again = () => void queries.invalidateQueries({ queryKey: ["scan", scan] });
    return follow(scan, {
      tell(story, lost) {
        become({ story, lost });
        if (!story.end) return;
        again();
        for (const key of ["accounts", "coverage"]) void queries.invalidateQueries({ queryKey: [key] });
      },
      gone: again,
    });
  }, [scan, queries]);
  return now;
}
