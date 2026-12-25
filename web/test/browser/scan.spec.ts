import type { Page } from "@playwright/test";
import { type App, expect, looksRight, test } from "./app";

const title = (name: string | RegExp) => ({ level: 1, name }) as const;

async function start(page: Page, app: App) {
  await page.goto(app.link);
  for (const [what, which] of [
    ["AWS profile on this computer", /lab/],
    ["Region", /us-east-1/],
    ["Start from", /EC2/],
  ] as const) {
    await page.getByRole("combobox", { name: what }).click();
    await page.getByRole("option", { name: which }).click();
  }
  await page.getByRole("button", { name: "Start scan" }).click();
  await expect(page.getByRole("heading", title("Following the connections"))).toBeVisible();
}

test.describe("a scan that stands still in the middle", () => {
  test.use({ different: { hold: 6 } });

  test("row 162: a reload shows the same, and it goes on to the end", async ({ page, app }) => {
    await start(page, app);
    const main = page.getByRole("main");
    await expect(main).toContainText("6 calls so far");
    await looksRight(page);
    const before = await main.innerText();
    await page.reload();
    await expect(main).toContainText("6 calls so far");
    expect(await main.innerText()).toBe(before);

    await app.go();
    await expect(page.getByRole("heading", title(/^Done\. We read all \d+ settings/))).toBeVisible();
    await expect(main).toContainText("Found 1 server");
    await looksRight(page);
    const after = await main.innerText();
    await page.reload();
    await expect(page.getByRole("heading", title(/^Done/))).toBeVisible();
    expect(await main.innerText()).toBe(after);
  });

  test("Stop", async ({ page, app }) => {
    await start(page, app);
    await page.getByRole("button", { name: "Stop scan" }).click();
    await expect(page.getByRole("heading", title("Stopped. This result is not complete"))).toBeVisible();
    await looksRight(page);
    await page.getByRole("button", { name: "Scan again" }).click();
    await expect(page).toHaveURL(`${app.address}/start`);
  });
});

test("a scan that never was", async ({ page, app }) => {
  await page.goto(app.link);
  await page.goto(`${app.address}/scan/nothing`);
  await expect(page.getByRole("heading", title("There is nothing here"))).toBeVisible();
  await looksRight(page);
});
