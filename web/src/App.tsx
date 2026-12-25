import { type ReactNode, useEffect, useState, useSyncExternalStore } from "react";
import { currentSession, onSession, type Session } from "./api/session";
import { Bar } from "./parts/Bar";
import { GlassTheme } from "./parts/Glass";

export function App() {
  const session = useSyncExternalStore(onSession, currentSession);
  return (
    <GlassTheme>
      <div className="room" />
      <Bar />
      <main className="mx-auto grid min-h-dvh w-[min(66rem,100%)] content-center px-5 pt-24 pb-16">
        <div aria-live="polite">
          <Page session={session} />
        </div>
      </main>
    </GlassTheme>
  );
}

function Page({ session }: { session: Session }) {
  switch (session.kind) {
    case "opening":
      return <Later>Connecting</Later>;
    case "connected":
      return (
        <Message title="You are connected">
          This page and the program in your terminal can talk to each other. Choosing an account comes next.
        </Message>
      );
    case "not_running":
      return (
        <Message title="CloudSentinel isn’t running">
          Start it again in the terminal. This page keeps trying.
        </Message>
      );
    case "no_cookies":
      return (
        <Message title="Your browser blocks cookies for this page">
          Allow them for 127.0.0.1, then open a new link: press Enter in the terminal where CloudSentinel
          runs.
        </Message>
      );
    case "refused":
      return <Message title={session.what}>{session.do}</Message>;
  }
}

function Message({ title, children }: { title: string; children: ReactNode }) {
  return (
    <>
      <h1 className="display max-w-[20ch] text-display">{title.replace(/\.$/, "")}</h1>
      <p className="mt-4 max-w-[54ch] text-lead text-soft">{children}</p>
    </>
  );
}

/** Nothing for a moment, because the program is on this computer and mostly answers at once. */
function Later({ children }: { children: ReactNode }) {
  const [shown, show] = useState(false);
  useEffect(() => {
    const timer = setTimeout(() => show(true), 300);
    return () => clearTimeout(timer);
  }, []);
  return shown ? <h1 className="heading text-title text-soft">{children}</h1> : null;
}
