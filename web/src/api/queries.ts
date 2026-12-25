import { QueryClient, useMutation, useQuery } from "@tanstack/react-query";
import { api, ask } from "./client";
import type { components } from "./types";

type Shapes = components["schemas"];
export type Profile = Shapes["ProfileLine"];
export type Checked = Shapes["CheckOut"];
export type Scan = Shapes["ScanLine"];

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

export const useStartScan = () =>
  useMutation({ mutationFn: (body: Shapes["ScanIn"]) => ask(api.POST("/api/scans", { body })) });

export const useStopScan = () =>
  useMutation({
    mutationFn: (scan: string) => ask(api.POST("/api/scans/{scan}/stop", { params: { path: { scan } } })),
  });

/** While it runs, every three seconds. */
export const useScan = (scan: string) =>
  useQuery({
    queryKey: ["scan", scan],
    queryFn: () => ask(api.GET("/api/scans/{scan}", { params: { path: { scan } } })),
    refetchInterval: (query) => (query.state.data?.status === "running" ? 3000 : false),
  });
