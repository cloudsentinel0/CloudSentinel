import { expect, looksRight, test } from "./app";

const title = (name: string | RegExp) => ({ name, level: 1 }) as const;

test("the link connects, and its code is gone", async ({ page, app, context }) => {
  await page.goto(app.link);
  await expect(page.getByRole("heading", title("You are connected"))).toBeVisible();
  await looksRight(page);

  expect(page.url()).toBe(`${app.address}/`);
  const chrome = await context.newCDPSession(page);
  const { entries } = await chrome.send("Page.getNavigationHistory");
  expect(entries.map((entry) => entry.url).filter((url) => url.includes("code"))).toEqual([]);

  await page.reload();
  await expect(page.getByRole("heading", title("You are connected"))).toBeVisible();
});

test("nothing is kept in the browser", async ({ page, app, context }) => {
  await page.goto(app.link);
  await expect(page.getByRole("heading", title("You are connected"))).toBeVisible();
  const kept = await page.evaluate(async () => ({
    local: localStorage.length,
    session: sessionStorage.length,
    databases: (await indexedDB.databases()).length,
    caches: (await caches.keys()).length,
    workers: (await navigator.serviceWorker.getRegistrations()).length,
    cookies: document.cookie,
  }));
  expect(kept).toEqual({ local: 0, session: 0, databases: 0, caches: 0, workers: 0, cookies: "" });
  const [cookie, ...more] = await context.cookies();
  expect(more).toEqual([]);
  expect(cookie).toMatchObject({ httpOnly: true, sameSite: "Strict" });
});

test("a used link says so, and a new one works in the same tab", async ({ page, app, browser }) => {
  const other = await (await browser.newContext()).newPage();
  await other.goto(app.link);
  await expect(other.getByRole("heading", title("You are connected"))).toBeVisible();

  await page.goto(app.link);
  await expect(page.getByRole("heading", { level: 1 })).toContainText(/link/i);
  await expect(page.getByText(/press Enter/i)).toBeVisible();
  await looksRight(page);

  await page.goto(await app.newLink());
  await expect(page.getByRole("heading", title("You are connected"))).toBeVisible();
  await other.context().close();
});

test("the address without a link gives nothing away", async ({ page, app }) => {
  await page.goto(app.address);
  await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
  await expect(page.getByText("You are connected")).toHaveCount(0);
  await looksRight(page);
});

test("a program that was started again wants a new link", async ({ page, app }) => {
  await page.goto(app.link);
  await expect(page.getByRole("heading", title("You are connected"))).toBeVisible();
  await app.stop();
  const link = await app.start();
  await page.reload();
  await expect(page.getByText("You are connected")).toHaveCount(0);
  await page.goto(link);
  await expect(page.getByRole("heading", title("You are connected"))).toBeVisible();
});

test("row 181: a program that doesn't answer is asked again, until it does", async ({ page, app }) => {
  await page.route("**/api/**", (route) => route.abort());
  await page.goto(app.link);
  await expect(page.getByRole("heading", title("CloudSentinel isn’t running"))).toBeVisible();
  expect(page.url()).toBe(`${app.address}/`);
  await looksRight(page);
  await page.unroute("**/api/**");
  await expect(page.getByRole("heading", title("You are connected"))).toBeVisible();
});

test("a browser that keeps no cookies is told", async ({ page, app }) => {
  await page.route("**/api/session", async (route) => {
    const answer = await route.fetch();
    await page.context().clearCookies(); // Playwright's own call has kept it
    await route.fulfill({ status: answer.status(), body: "" });
  });
  await page.goto(app.link);
  await expect(page.getByRole("heading", title("Your browser blocks cookies for this page"))).toBeVisible();
  await looksRight(page);
});
