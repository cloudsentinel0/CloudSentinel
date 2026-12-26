import { StrictMode, startTransition, useEffect, useState, ViewTransition } from "react";
import { createRoot } from "react-dom/client";
import { Bar, type Screen } from "@/components/Bar";
import { GlassTheme } from "@/components/Glass";
import { Coverage } from "@/screens/Coverage";
import { Overview } from "@/screens/Overview";
import { Scan } from "@/screens/Scan";
import { Server } from "@/screens/Server";
import { Start } from "@/screens/Start";
import "./styles.css";

const read = () => (location.hash.slice(1).split("?")[0] || "start") as Screen;

function App() {
  const [screen, setScreen] = useState<Screen>(read);
  useEffect(() => { const f = () => startTransition(() => { setScreen(read()); scrollTo(0, 0); }); addEventListener("hashchange", f); return () => removeEventListener("hashchange", f); }, []);
  const go = (s: Screen) => { location.hash = s; };
  return (
    <GlassTheme>
      <div className="room" />
      <Bar screen={screen} go={go} />
      <ViewTransition key={screen}>
        {screen === "start" ? <Start scan={() => go("scan")} /> : screen === "scan" ? <Scan done={() => go("server")} stop={() => go("start")} /> : screen === "overview" ? <Overview open={() => go("server")} coverage={() => go("coverage")} /> : screen === "coverage" ? <Coverage /> : <Server back={() => go("overview")} />}
      </ViewTransition>
    </GlassTheme>
  );
}

createRoot(document.getElementById("root")!).render(<StrictMode><App /></StrictMode>);
