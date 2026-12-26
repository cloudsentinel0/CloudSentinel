/** What must be true on every page. A new page goes into `PAGES`. */
import type { Page } from "@playwright/test";
import { type App, expect, looksRight, startScan, test } from "./app";

const NASTY = `<b onclick="x">acme</b>\u202E ${"长".repeat(80)}`;
test.use({ different: { hold: 6, profiles: [NASTY], refuse: ["s3:ListBuckets"] } });

/** Goes to each page in turn. */
async function everyPage(page: Page, app: App, look: (name: string) => Promise<void>) {
  await page.goto(app.link);
  await expect(page.getByRole("heading", { level: 1, name: "See how someone could get in" })).toBeVisible();
  await look("start");
  await page.goto(`${app.address}/start?open=access`);
  await expect(page.getByRole("dialog", { name: "Set up read access" })).toBeVisible();
  await look("set up read access");
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await startScan(page);
  await expect(page.getByRole("main")).toContainText("6 calls so far");
  await look("a scan that runs");
  await app.go();
  await expect(page.getByRole("heading", { level: 1, name: /^Done/ })).toBeVisible();
  await look("a scan that is done");
  await page.getByRole("button", { name: "Show what we read" }).click();
  await expect(page.getByRole("heading", { level: 1, name: /^We read/ })).toBeVisible();
  await look("what we read");
}

/** What sticks out of the window, or out of the bar. A bar that floats doesn't make the page wider, so that says nothing. */
const outside = (page: Page) =>
  page.evaluate(() => {
    const bar = document.querySelector("header")?.getBoundingClientRect();
    return [...document.querySelectorAll("header *, h1, h2, p, li, td, th, a, button, input, code")].flatMap(
      (one) => {
        const { left, right, top, bottom, width } = one.getBoundingClientRect();
        const hidden = width <= 1 || getComputedStyle(one).position === "absolute";
        const inBar = one.closest("header a, header button, header span");
        const out =
          left < 0 || right > innerWidth || (inBar && bar && (top < bar.top || bottom > bar.bottom));
        return !hidden && out ? [one.outerHTML.slice(0, 90)] : [];
      },
    );
  });

test("row 171: names from strangers are text, are cut, and overlap nothing", async ({ page, app }) => {
  await everyPage(page, app, async () => {
    await looksRight(page);
    await expect(page.locator("b[onclick]")).toHaveCount(0);
  });
  if ((page.viewportSize()?.width ?? 0) > 700)
    await expect(page.getByRole("banner")).toContainText('<b onclick="x">acme</b…');
});

test("row 172: the keyboard reaches everything, the focus shows, Esc closes", async ({ page, app }) => {
  await everyPage(page, app, async (name) => {
    const reachable = await page
      .locator("a[href], button:not([disabled]):not([data-disabled]), input:not([tabindex='-1'])")
      .filter({ visible: true })
      .count();
    await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur());
    const seen = new Set<string>();
    for (let i = 0; i < reachable + 6; i++) {
      await page.keyboard.press("Tab");
      const found = await page.evaluate(() => {
        const one = document.activeElement;
        if (!one || one === document.body || one.hasAttribute("data-base-ui-focus-guard")) return null;
        const { outlineStyle, outlineWidth } = getComputedStyle(one);
        const all = [...document.querySelectorAll("*")];
        return { at: String(all.indexOf(one)), shows: outlineStyle !== "none" && outlineWidth !== "0px" };
      });
      if (!found) continue;
      expect(found.shows, `${name}: the focus can be seen`).toBe(true);
      seen.add(found.at);
    }
    expect(seen.size, `${name}: all of ${reachable} can be reached`).toBeGreaterThanOrEqual(reachable);
  });
  await page.goto(`${app.address}/start`);
  await page.getByRole("combobox", { name: "AWS profile on this computer" }).press("Enter");
  await expect(page.getByRole("listbox")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("listbox")).toHaveCount(0);
});

test("row 173: axe finds no problem, and every page has one main heading", async ({ page, app }) => {
  await everyPage(page, app, async () => {
    await looksRight(page);
    await expect(page.getByRole("heading", { level: 1, includeHidden: true })).toHaveCount(1);
    await expect(page.getByRole("main", { includeHidden: true })).toHaveCount(1);
  });
});

test("row 174: without motion nothing moves, and the same is there", async ({ page, app }) => {
  await page.emulateMedia({ reducedMotion: "reduce" });
  await everyPage(page, app, async (name) => {
    const moving = await page.evaluate(() =>
      [...document.querySelectorAll("*")].flatMap((one) => {
        const { transitionDuration, animationDuration, animationName } = getComputedStyle(one);
        const longest = Math.max(
          ...transitionDuration.split(",").map(Number.parseFloat),
          ...(animationName === "none" ? [0] : animationDuration.split(",").map(Number.parseFloat)),
        );
        return longest > 0.011 ? [one.outerHTML.slice(0, 80)] : [];
      }),
    );
    expect(moving, name).toEqual([]);
  });
});

test("row 175: without see-through surfaces the text stays readable", async ({ page, app }) => {
  const browser = await page.context().newCDPSession(page);
  await browser.send("Emulation.setEmulatedMedia", {
    features: [{ name: "prefers-reduced-transparency", value: "reduce" }],
  });
  await everyPage(page, app, async (name) => {
    const blurred = await page.evaluate(
      () =>
        [...document.querySelectorAll("*")].filter((one) => getComputedStyle(one).backdropFilter !== "none")
          .length,
    );
    expect(blurred, name).toBe(0);
    await looksRight(page);
  });
});

test("row 176: nothing is wider than the window", async ({ page, app }) => {
  await everyPage(page, app, async (name) => {
    for (const width of [page.viewportSize()?.width ?? 0, 320]) {
      await page.setViewportSize({ width, height: 800 });
      expect(await outside(page), `${name} at ${width}`).toEqual([]);
    }
    await page.setViewportSize({ width: 390, height: 800 });
    const wide = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
    expect(wide, name).toBeLessThanOrEqual(0);
  });
});

test("row 180: our own content policy holds, and the console stays empty", async ({
  page,
  app,
  complaints,
}) => {
  let policy: string | undefined;
  page.on("response", (answer) => {
    if (answer.url().startsWith(app.address)) policy ??= answer.headers()["content-security-policy"];
  });
  await everyPage(page, app, async (name) => expect(complaints, name).toEqual([]));
  expect(policy).toContain("default-src");
});
