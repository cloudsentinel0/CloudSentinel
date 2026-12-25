// node tools/drive.mjs <absolute path of index.html> <folder for pictures> [phone|clicks|light|pictures|sheet|speed]
// Opens the page in headless Chrome over its debug port. No extra packages. Run one part per process: a tab in the
// background counts as hidden, and then clicks and animations do not behave as they do for a person.
import { spawn } from "node:child_process";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
const [, , html, out, only] = process.argv;
mkdirSync(out, { recursive: true });
const prof = mkdtempSync(join(tmpdir(), "mockup-"));
const chrome = spawn(process.env.CHROME ?? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", ["--headless=new", `--user-data-dir=${prof}`, "--no-first-run", "--hide-scrollbars", "--remote-debugging-port=0", "--window-size=1440,900", "about:blank"], { stdio: ["ignore", "ignore", "pipe"] });
const base = await new Promise((ok, no) => { let t = ""; chrome.stderr.on("data", (d) => { t += d; const m = t.match(/ws:\/\/([^/]+)\//); if (m) ok(m[1]); }); setTimeout(() => no(new Error("no debug port")), 15000); });
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
export async function tab() {
  const t = await (await fetch(`http://${base}/json/new?about:blank`, { method: "PUT" })).json();
  const ws = new WebSocket(t.webSocketDebuggerUrl); await new Promise((r) => { ws.onopen = r; });
  let id = 0; const open = new Map(); const errors = [];
  ws.onmessage = (e) => { const m = JSON.parse(e.data); if (m.id) { open.get(m.id)?.(m); open.delete(m.id); } else if (m.method === "Runtime.exceptionThrown") errors.push(m.params.exceptionDetails.exception?.description?.slice(0, 300)); else if (m.method === "Runtime.consoleAPICalled" && ["error", "warning"].includes(m.params.type)) errors.push(m.params.args.map((a) => a.value ?? a.description).join(" ").slice(0, 300)); };
  const send = (method, params = {}) => new Promise((r) => { const i = ++id; open.set(i, (m) => r(m.result ?? m)); ws.send(JSON.stringify({ id: i, method, params })); });
  await send("Runtime.enable"); await send("Page.enable"); await send("Page.bringToFront");
  const js = async (x) => { const r = await send("Runtime.evaluate", { expression: x, awaitPromise: true, returnByValue: true }); if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text); return r.result?.value; };
  return { errors, send, js,
    size: (w, h, phone = false, scale = phone ? 2 : 1) => send("Emulation.setDeviceMetricsOverride", { width: w, height: h, deviceScaleFactor: scale, mobile: phone }),
    go: async (hash, ms = 1500) => { await send("Page.navigate", { url: "about:blank" }); await send("Page.navigate", { url: `file://${html}#${hash}` }); await wait(ms); },
    shot: async (name, full = false) => { const r = await send("Page.captureScreenshot", { format: "png", captureBeyondViewport: full }); writeFileSync(join(out, `${name}.png`), Buffer.from(r.data, "base64")); },
    key: async (key, code = key) => { for (const type of ["keyDown", "keyUp"]) await send("Input.dispatchKeyEvent", { type, key, code, windowsVirtualKeyCode: { Tab: 9, Enter: 13, Escape: 27, " ": 32 }[key] ?? 0, ...(key === "Enter" && type === "keyDown" ? { text: "\r" } : {}) }); },
    click: async (sel) => { const p = await js(`(()=>{const e=${sel};if(!e)return null;e.scrollIntoView({block:"center"});const b=e.getBoundingClientRect();return [b.x+b.width/2,b.y+b.height/2]})()`); if (!p) throw new Error("not found: " + sel); await wait(120); for (const type of ["mousePressed", "mouseReleased"]) await send("Input.dispatchMouseEvent", { type, x: p[0], y: p[1], button: "left", clickCount: 1 }); } };
}
const text = (t, tag = "button") => `[...document.querySelectorAll(${JSON.stringify(tag)})].find(e=>e.textContent.includes(${JSON.stringify(t)}))`;
const fps = `new Promise(r=>{let n=0,worst=0,a=performance.now(),l=a;const f=t=>{n++;worst=Math.max(worst,t-l);l=t;t-a<2500?requestAnimationFrame(f):r({fps:Math.round(n/2.5),worst:Math.round(worst)})};requestAnimationFrame(f)})`;
const parts = {
  async phone() { const t = await tab(); await t.size(390, 844, true); for (const [n, h] of [["server", "server"], ["overview", "overview"], ["start", "start"], ["coverage", "coverage"], ["scan", "scan?round=4"], ["sheet", "server?sheet=policy"]]) { await t.go(h, 1300); console.log("phone", n, "page width", await t.js("document.documentElement.scrollWidth"), "of 390"); await t.shot(`phone-${n}`, n !== "sheet"); } return t.errors; },
  async clicks() { const t = await tab(); await t.size(1440, 900); await t.go("start"); const say = async (l) => console.log("click:", l, "|", await t.js("document.querySelector('h1').textContent"), "|", await t.js("location.hash"));
    console.log("start button off until a service is chosen:", await t.js(`${text("Start scan")}.disabled`)); await t.click(`document.querySelector('[aria-label="Start from"]')`); await wait(400); await t.shot("select"); await t.click(`[...document.querySelectorAll('[role=option]')].find(e=>e.textContent.includes("EC2"))`); await wait(300); await t.click(text("Start scan")); await wait(500); await say("scan started"); await wait(7600); await say("scan finished"); await t.click(text("Show the results")); await wait(1400); await say("results");
    await t.click(`document.querySelectorAll("[role=switch]")[1]`); await wait(900); await say("three ports closed"); await t.click(`document.querySelectorAll("[role=switch]")[2]`); await wait(900); await say("and backups private"); await t.js("scrollTo(0,0)"); await wait(300); await t.shot("all-fixed"); await t.click(`document.querySelectorAll("[role=switch]")[2]`); await wait(700); await say("backups public again");
    await t.js("document.querySelector('.react-flow__node[data-id=role]').focus()"); await t.key("Enter"); await wait(900); console.log("keyboard opens sheet:", await t.js("document.querySelector('[role=dialog]')?.textContent.slice(0,40)")); await t.key("Escape"); await wait(900); console.log("Escape closes it:", await t.js("!document.querySelector('[role=dialog]')"), "| focus back on", await t.js("document.activeElement?.getAttribute('data-id') ?? document.activeElement?.tagName")); return t.errors; },
  async speed() { const t = await tab(); await t.size(1440, 900, false, 2); console.log("renderer:", await t.js(`(()=>{const g=document.createElement('canvas').getContext('webgl');const x=g&&g.getExtension('WEBGL_debug_renderer_info');return x?g.getParameter(x.UNMASKED_RENDERER_WEBGL):'none'})()`)); for (const [n, h] of [["server, nothing selected", "server"], ["server, moving light", "server?path=customer"], ["sheet open", "server?sheet=policy"], ["start", "start"]]) { await t.go(h, 1800); console.log("speed:", n, JSON.stringify(await t.js(fps))); } return t.errors; },
  async light() { const t = await tab(); await t.size(1440, 900); const seen = []; for (let i = 0; i < 10; i++) { await t.go("server", 1700); seen.push(await t.js(`[...document.querySelectorAll('.beam-core')].filter(p=>Math.abs(parseFloat(getComputedStyle(p).strokeDashoffset))<0.02).length`)); } console.log("beams fully lit 1.7 s after loading, ten loads:", seen.join(" ")); return t.errors; },
  async pictures() { const t = await tab(); await t.size(1440, 900); for (const [n, h] of [["start", "start"], ["scan", "scan?round=4"], ["servers", "overview"], ["server", "server"], ["one-path", "server?path=customer"], ["all-closed", "server?fix=p22,p8080,p3306,public"], ["sheet", "server?sheet=server"], ["read", "coverage"]]) { await t.go(h, n === "one-path" ? 1300 : 1900); await t.shot(n); } return t.errors; },
  async step9() { const t = await tab(); for (const [w, h, phone, pre] of [[1440, 900, false, ""], [390, 844, true, "phone-"]]) { await t.size(w, h, phone); for (const [n, at] of [["first-time", "start?state=none"], ["sign-in-ended", "start?state=ended"], ["root-user", "start?state=root"], ["read-access", "start?state=none&sheet=access"], ["scan", "scan?round=4"]]) { await t.go(at, 1900); console.log(pre + n, "page width", await t.js("document.documentElement.scrollWidth"), "of", w); await t.shot(pre + n, phone && n !== "read-access"); } } return t.errors; },
  async sheet() { const t = await tab(); await t.size(1440, 900, false, 2); await t.go("server?sheet=policy", 1800); await t.shot("sheet2x"); await t.go("server", 1800); await t.shot("server2x"); return t.errors; },
};
const names = only ? only.split(",") : Object.keys(parts).filter((p) => p !== "speed");
const errs = (await Promise.all(names.map(async (n) => { try { return (await parts[n]()).map((e) => `${n}: ${e}`); } catch (e) { return [`${n} FAILED: ${e.message}`]; } }))).flat();
if (!only) errs.push(...(await parts.speed()).map((e) => `speed: ${e}`)); // alone, so the other tabs don't slow it down
console.log(errs.length ? `console problems:\n${[...new Set(errs)].join("\n")}` : "no console errors or warnings");
chrome.kill(); await wait(400); rmSync(prof, { recursive: true, force: true }); process.exit(0);
