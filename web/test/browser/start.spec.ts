import { expect, looksRight, test } from "./app";

const CONNECTED = "See how someone could get in";
const title = (name: string | RegExp) => ({ name, level: 1 }) as const;

test("the link connects, and its code is gone", async ({ page, app, context }) => {
  await page.goto(app.link);
  await expect(page.getByRole("heading", title(CONNECTED))).toBeVisible();
  await looksRight(page);

  expect(page.url()).toBe(`${app.address}/start`);
  const chrome = await context.newCDPSession(page);
  const { entries } = await chrome.send("Page.getNavigationHistory");
  expect(entries.map((entry) => entry.url).filter((url) => url.includes("code"))).toEqual([]);

  await page.reload();
  await expect(page.getByRole("heading", title(CONNECTED))).toBeVisible();
});

test("nothing is kept in the browser", async ({ page, app, context }) => {
  await page.goto(app.link);
  await expect(page.getByRole("heading", title(CONNECTED))).toBeVisible();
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
  await expect(other.getByRole("heading", title(CONNECTED))).toBeVisible();

  await page.goto(app.link);
  await expect(page.getByRole("heading", { level: 1 })).toContainText(/link/i);
  await expect(page.getByText(/press Enter/i)).toBeVisible();
  await looksRight(page);

  await page.goto(await app.newLink());
  await expect(page.getByRole("heading", title(CONNECTED))).toBeVisible();
  await other.context().close();
});

test("the address without a link gives nothing away", async ({ page, app }) => {
  await page.goto(app.address);
  await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
  await expect(page.getByText(CONNECTED)).toHaveCount(0);
  await looksRight(page);
});

test("a program that was started again wants a new link", async ({ page, app }) => {
  await page.goto(app.link);
  await expect(page.getByRole("heading", title(CONNECTED))).toBeVisible();
  await app.stop();
  const link = await app.start();
  await page.reload();
  await expect(page.getByText(CONNECTED)).toHaveCount(0);
  await page.goto(link);
  await expect(page.getByRole("heading", title(CONNECTED))).toBeVisible();
});

test("row 181: a program that doesn't answer is asked again, until it does", async ({ page, app }) => {
  await page.route("**/api/**", (route) => route.abort());
  await page.goto(app.link);
  await expect(page.getByRole("heading", title("CloudSentinel isn’t running"))).toBeVisible();
  expect(page.url()).toBe(`${app.address}/`);
  await looksRight(page);
  await page.unroute("**/api/**");
  await expect(page.getByRole("heading", title(CONNECTED))).toBeVisible();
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

test.describe("choosing where to start", () => {
  test.use({ different: { hold: 6 } });

  test("nothing is chosen, and three choices start a scan", async ({ page, app }) => {
    await page.goto(app.link);
    const button = page.getByRole("button", { name: "Start scan" });
    const [profile, region, service] = ["AWS profile on this computer", "Region", "Start from"].map((name) =>
      page.getByRole("combobox", { name }),
    );
    if (!profile || !region || !service) throw new Error("three choices");
    await expect(profile).toHaveText("Choose a profile");
    await expect(region).toHaveText("Choose a region");
    await expect(service).toHaveText("Choose a service");
    await expect(region).toBeDisabled();
    await expect(button).toHaveAccessibleDescription("Choose a profile first");
    await looksRight(page);

    // with the keyboard only
    await profile.focus();
    await page.keyboard.press("Enter");
    await expect(page.getByRole("option", { name: /lab/ })).toBeVisible();
    await looksRight(page);
    await page.keyboard.type("lab");
    await page.keyboard.press("Enter");
    await expect(page.getByText("Account 1111 2222 3333, as role CloudSentinelRead")).toBeVisible();
    await expect(region).toHaveText("Choose a region"); // the profile has one, and still we don't choose

    await region.click();
    await expect(page.getByRole("option")).toHaveText(["us-east-1, N. Virginia"]); // the other one is switched off
    await page.getByRole("option").click();
    await expect(page.getByText("as role CloudSentinelRead, in us-east-1")).toBeVisible();
    await expect(button).toHaveAccessibleDescription("Choose a service first");
    await button.click({ force: true }); // grey: nothing happens
    await service.click();
    await expect(page.getByRole("option", { name: "S3 buckets (next version)" })).toBeDisabled();
    await page.getByRole("option", { name: "EC2 servers" }).click();
    await looksRight(page);
    await button.click();

    await expect(page.getByRole("heading", title("Following the connections"))).toBeVisible();
    await looksRight(page);
    await page.getByRole("button", { name: "Stop scan" }).click();
    await expect(page.getByRole("heading", title("Stopped. This result is not complete"))).toBeVisible();
  });

  test("a second scan leads to the one that runs", async ({ page, app }) => {
    await page.goto(app.link);
    const choose = async () => {
      for (const [what, which] of [
        ["AWS profile on this computer", /lab/],
        ["Region", /us-east-1/],
        ["Start from", /EC2/],
      ] as const) {
        await page.getByRole("combobox", { name: what }).click();
        await page.getByRole("option", { name: which }).click();
      }
      await page.getByRole("button", { name: "Start scan" }).click();
    };
    await choose();
    await expect(page.getByRole("heading", title("Following the connections"))).toBeVisible();
    const first = page.url();
    await page.goto(`${app.address}/start`);
    await choose();
    await expect(page.getByRole("heading", { level: 2, name: "A scan is already running" })).toBeVisible();
    await looksRight(page);
    await page.getByRole("button", { name: "Show it" }).click();
    await expect(page).toHaveURL(first);
    await app.go();
    await expect(page.getByRole("heading", title(/^Done/))).toBeVisible();
  });
});

test.describe("a sign-in that has ended", () => {
  test.use({ different: { trouble: "signed_out" } });

  test("says what to do", async ({ page, app }) => {
    await page.goto(app.link);
    await page.getByRole("combobox", { name: "AWS profile on this computer" }).click();
    await page.getByRole("option", { name: /lab/ }).click();
    await expect(
      page.getByRole("heading", { level: 2, name: "The sign-in for lab has ended" }),
    ).toBeVisible();
    await expect(page.getByText("aws sso login --profile lab")).toBeVisible();
    await expect(page.getByRole("button", { name: "Check again" })).toBeVisible();
    await looksRight(page);
  });
});

test.describe("nobody is signed in on this computer", () => {
  test.use({ different: { profiles: [] } });

  test("rows 1 and 169: three steps, and the sheet with what to copy", async ({ page, app }) => {
    await page.goto(app.link);
    await expect(
      page.getByRole("heading", { level: 2, name: "1. Sign in with the AWS tools" }),
    ).toBeVisible();
    await page.getByRole("tab", { name: "Identity Center" }).click();
    await expect(page.getByText("aws configure sso")).toBeVisible();
    await looksRight(page);

    const button = page.getByRole("button", { name: "Set up read access" });
    const sheet = page.getByRole("dialog", { name: "Set up read access" });
    await button.click();
    await expect(sheet).toBeVisible();
    await expect(page).toHaveURL(`${app.address}/start?open=access`);
    await looksRight(page);
    await page.goBack(); // Back closes the sheet and stays here
    await expect(sheet).toHaveCount(0);
    await expect(page).toHaveURL(`${app.address}/start`);

    await button.press("Enter");
    await expect(sheet).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(sheet).toHaveCount(0);
    await expect(button).toBeFocused();
    await expect(page).toHaveURL(`${app.address}/start`);

    await page.goto(`${app.address}/start?open=access`); // a reload shows the same
    await expect(sheet).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(sheet).toHaveCount(0);
    await expect(page).toHaveURL(`${app.address}/start`);
  });
});

test.describe("the root user", () => {
  test.use({ different: { trouble: "root_user" } });

  test("is led to a role that only reads", async ({ page, app }) => {
    await page.goto(app.link);
    await page.getByRole("combobox", { name: "AWS profile on this computer" }).click();
    await page.getByRole("option", { name: /lab/ }).click();
    await page.getByRole("button", { name: "Set up read access" }).click();
    await expect(page.getByText("The root user can’t take a role")).toBeVisible();
    await looksRight(page);
  });
});

test.describe("names written by strangers", () => {
  const nasty = '<img src=x onerror="document.title=1">';
  test.use({ different: { profiles: [nasty, "x".repeat(200), "acme\u202Egnp"] } });

  test("stay text, and fit", async ({ page, app }) => {
    await page.goto(app.link);
    const profile = page.getByRole("combobox", { name: "AWS profile on this computer" });
    await profile.click();
    await expect(page.getByRole("option").first()).toContainText(nasty);
    await expect(page.getByRole("option").last()).toContainText("acme[U+202E]gnp");
    await looksRight(page);
    await page.getByRole("option").nth(1).click();
    await expect(profile).toHaveText(`${"x".repeat(22)}…${"x".repeat(10)}`);
    await looksRight(page);
    expect(await page.title()).toBe("CloudSentinel");
  });
});
