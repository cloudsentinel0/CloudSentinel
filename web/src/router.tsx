import {
  createRootRoute,
  createRoute,
  createRouter,
  Outlet,
  redirect,
  useNavigate,
  useRouter,
  useSearch,
} from "@tanstack/react-router";
import { useRef } from "react";
import { allAccounts } from "./api/queries";
import type { Access } from "./screens/Access";
import { Read } from "./screens/read/Read";
import { Scan } from "./screens/scan/Scan";
import { Start } from "./screens/start/Start";
import { Top } from "./screens/Top";

const root = createRootRoute({
  component: () => (
    <>
      <Top />
      <Outlet />
    </>
  ),
  notFoundComponent: Nowhere,
});

const home = createRoute({
  getParentRoute: () => root,
  path: "/",
  beforeLoad: async () => {
    const [newest] = await allAccounts().catch(() => []);
    const place = newest?.regions[0];
    if (!newest || !place) throw redirect({ to: "/start", replace: true });
    throw redirect({
      to: "/a/$account/$region/read",
      params: { account: newest.id, region: place.region },
      replace: true,
    });
  },
});
/** An open sheet is part of the address: a reload shows it again, and Back closes it. */
const sheet = (search: Record<string, unknown>): { open?: "access" } =>
  search.open === "access" ? { open: "access" } : {};

function useAccess(): Access {
  const open = useSearch({ strict: false }).open === "access";
  const navigate = useNavigate();
  const { history } = useRouter();
  const opened = useRef(false); // by a click here, so the step before is this page without the sheet
  return {
    open,
    set(wanted) {
      if (wanted === open) return;
      if (!wanted && opened.current) history.back();
      else void navigate({ to: ".", search: wanted ? { open: "access" } : {}, replace: !wanted });
      opened.current = wanted;
    },
  };
}

const start = createRoute({
  getParentRoute: () => root,
  path: "/start",
  validateSearch: sheet,
  component: function StartPage() {
    return <Start access={useAccess()} />;
  },
});
const scan = createRoute({
  getParentRoute: () => root,
  path: "/scan/$scan",
  component: function ScanPage() {
    const { scan: id } = scan.useParams();
    return <Scan key={id} id={id} />;
  },
});
const read = createRoute({
  getParentRoute: () => root,
  path: "/a/$account/$region/read",
  validateSearch: sheet,
  component: function ReadPage() {
    return <Read {...read.useParams()} access={useAccess()} />;
  },
});

export const newRouter = () => createRouter({ routeTree: root.addChildren([home, start, scan, read]) });

declare module "@tanstack/react-router" {
  interface Register {
    router: ReturnType<typeof newRouter>;
  }
}

function Nowhere() {
  return (
    <main className="mx-auto w-[min(66rem,100%-2.5rem)] pt-28">
      <h1 className="display text-display">There is nothing here</h1>
      <p className="mt-4 text-lead text-soft">
        <a href="/start" className="underline underline-offset-4">
          Go to the Start page
        </a>
      </p>
    </main>
  );
}
