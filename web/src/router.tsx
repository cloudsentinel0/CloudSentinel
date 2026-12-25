import { createRootRoute, createRoute, createRouter, Outlet, redirect } from "@tanstack/react-router";
import { Scan } from "./screens/scan/Scan";
import { Start } from "./screens/start/Start";

const root = createRootRoute({ component: Outlet, notFoundComponent: Nowhere });

const home = createRoute({
  getParentRoute: () => root,
  path: "/",
  beforeLoad: () => {
    throw redirect({ to: "/start", replace: true });
  },
});
const start = createRoute({ getParentRoute: () => root, path: "/start", component: Start });
const scan = createRoute({
  getParentRoute: () => root,
  path: "/scan/$scan",
  component: function ScanPage() {
    const { scan: id } = scan.useParams();
    return <Scan key={id} id={id} />;
  },
});

export const newRouter = () => createRouter({ routeTree: root.addChildren([home, start, scan]) });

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
