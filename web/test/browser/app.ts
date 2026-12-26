import { AxeBuilder } from "@axe-core/playwright";
import { test as base, expect, type Page } from "@playwright/test";

const ASK = "http://127.0.0.1:48790/apps";

export interface App {
  link: string;
  address: string;
  newLink(): Promise<string>;
  stop(): Promise<void>;
  start(): Promise<string>;
  /** Lets a scan that stands still go on. */
  go(): Promise<void>;
}

/** What is different in this test's account, see tests/play_page.py. */
export interface Different {
  hold?: number;
  profiles?: string[];
  regions?: null;
  trouble?: "signed_out" | "root_user";
  refuse?: string[];
}

/** Each test has its own app on its own port. On every page: no request leaves it, and the console stays empty. */
export const test = base.extend<{ different: Different; app: App; complaints: string[] }>({
  different: [{}, { option: true }],
  app: async ({ request, different }, use) => {
    const ask = async (path: string, data = {}) => {
      const answer = await request.post(ASK + path, { data });
      expect(answer.ok()).toBe(true);
      return answer.json();
    };
    const { port, link } = await ask("", different);
    await use({
      link,
      address: `http://127.0.0.1:${port}`,
      newLink: async () => (await ask(`/${port}/link`)).link,
      stop: () => ask(`/${port}/stop`),
      start: async () => (await ask(`/${port}/start`)).link,
      go: () => ask(`/${port}/go`),
    });
  },
  complaints: [
    async ({ page, app }, use) => {
      const complaints: string[] = [];
      page.on("pageerror", (error) => complaints.push(String(error)));
      page.on("console", (line) => {
        // Chrome writes this line for every refused call. The tests look at those themselves.
        if (!line.text().startsWith("Failed to load resource")) complaints.push(line.text());
      });
      page.on("request", (request) => {
        const url = request.url();
        if (!url.startsWith(`${app.address}/`) && !url.startsWith("data:")) complaints.push(`asked ${url}`);
      });
      await use(complaints);
      expect(complaints).toEqual([]);
    },
    { auto: true },
  ],
});

/** Nobody is kept out, and nothing sticks out to the side. */
export async function looksRight(page: Page) {
  // half faded in, everything looks too pale
  await page.evaluate(() => Promise.allSettled(document.getAnimations().map((one) => one.finished)));
  const found = await new AxeBuilder({ page })
    .exclude("[data-base-ui-portal]")
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"])
    .analyze();
  expect(found.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.html).join(" ")}`)).toEqual([]);
  if (await page.locator("[data-base-ui-portal]").count()) {
    // An open list hangs beside the page's regions, on purpose. All other rules count for it too.
    const list = await new AxeBuilder({ page })
      .include("[data-base-ui-portal]")
      .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
      .analyze();
    expect(list.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.html).join(" ")}`)).toEqual([]);
  }
  expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0);
}

export { expect };

/** The link works once. */
export async function openAndScan(page: Page, app: App) {
  await page.goto(app.link);
  await startScan(page);
}

/** Picks the first profile, the region and EC2, and starts. */
export async function startScan(page: Page) {
  for (const [what, which] of [
    ["AWS profile on this computer", /./],
    ["Region", /us-east-1/],
    ["Start from", /EC2/],
  ] as const) {
    await page.getByRole("combobox", { name: what }).click();
    await page.getByRole("option", { name: which }).first().click();
  }
  await page.getByRole("button", { name: "Start scan" }).click();
  await expect(page).toHaveURL(/\/scan\/[^/]+$/); // a small account is read before anybody sees it running
}
