import { LiquiGlass, type LiquiGlassProps, LiquiThemeProvider, prismGlassTheme } from "@liqui-design/glass";
import type { ReactNode } from "react";

/** The light comes from the left, so every rim is lit from the left. Rainbow edges triple the drawing cost. */
const glass = { ...prismGlassTheme, lightAngle: -72, dispersion: 0, frost: 0.42, specular: 0.9 };

export function GlassTheme({ children }: { children: ReactNode }) {
  return (
    <LiquiThemeProvider theme={{ glass }} injectTokens={false}>
      {children}
    </LiquiThemeProvider>
  );
}

/** Only for what floats. Lists and long text stand on a plain plate. */
export function Pane(props: LiquiGlassProps) {
  return <LiquiGlass radius={18} blur={1} refraction={92} bezel={18} {...props} />;
}
