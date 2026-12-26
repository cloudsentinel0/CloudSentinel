import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  build: {
    outDir: "../src/cloudsentinel/web_dist",
    emptyOutDir: true,
    assetsInlineLimit: 0, // small fonts would go into the CSS, and our own content policy blocks them there
  },
  server: {
    host: "127.0.0.1",
    port: 5173,
    strictPort: true, // the backend only lets this one in
    fs: { allow: [".", "../src/cloudsentinel/collect"] }, // the read-only policy, for "Set up read access"
    proxy: { "/api": { target: "http://127.0.0.1:8750" } },
  },
  test: {
    environment: "jsdom",
    environmentOptions: { jsdom: { url: "http://127.0.0.1:8750/" } },
    include: ["src/**/*.test.{ts,tsx}"],
    css: { include: [/styles\.css/] }, // or a test that reads it would get an empty text
    setupFiles: ["test/setup.ts"],
    testTimeout: 30_000, // a busy computer is no broken page
    server: { deps: { inline: [/@liqui-design/] } }, // it imports a CSS file
  },
});
