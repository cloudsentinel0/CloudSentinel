import { defineConfig } from "@playwright/test";

/** Uses the Chrome that is installed, with an empty profile. Each test starts its own app on a saved account. */
export default defineConfig({
  testDir: "test/browser",
  outputDir: "node_modules/.browser-tests", // pictures of failures. Never in git
  fullyParallel: true,
  workers: 4,
  timeout: 20_000,
  reporter: "line",
  webServer: {
    command: "uv run --project .. python ../tests/play_page.py",
    url: "http://127.0.0.1:48790/",
    reuseExistingServer: false,
  },
  use: { channel: "chrome", colorScheme: "dark" },
  projects: [
    { name: "wide", use: { viewport: { width: 1440, height: 900 } } },
    { name: "phone", use: { viewport: { width: 390, height: 844 } } },
  ],
});
