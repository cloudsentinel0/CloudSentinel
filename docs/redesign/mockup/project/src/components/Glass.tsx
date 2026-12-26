import { LiquiGlass, type LiquiGlassProps, LiquiThemeProvider, prismGlassTheme } from "@liqui-design/glass";
import type { ReactNode } from "react";

/** The light in this app comes from the left, so every rim is lit from the left. */
export const glass = { ...prismGlassTheme, lightAngle: -72, dispersion: 0, frost: 0.42, specular: 0.9 };

export const GlassTheme = ({ children }: { children: ReactNode }) => (
  <LiquiThemeProvider theme={{ glass }} injectTokens={false}>{children}</LiquiThemeProvider>
);

/** A pane light passes through. Only controls and map panes are glass. Text-heavy areas are plain plates. */
export const Pane = (p: LiquiGlassProps) => <LiquiGlass radius={18} blur={1} refraction={92} bezel={18} {...p} />;
