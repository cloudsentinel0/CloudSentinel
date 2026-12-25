import { expect, looksRight, openAndScan, test } from "./app";

const title = (name: string | RegExp) => ({ level: 1, name }) as const;

test.describe("a scan where AWS refused something", () => {
  test.use({ different: { refuse: ["s3:ListBuckets", "iam:GetAccountAuthorizationDetails"] } });

  test("says what is missing, and copies the permissions", async ({ page, app, context }) => {
    await context.grantPermissions(["clipboard-read", "clipboard-write"]);
    await openAndScan(page, app);
    await page.getByRole("button", { name: "Show what we read" }).click();
    await expect(page).toHaveURL(/\/a\/aws(:|%3A)111122223333\/us-east-1\/read$/);
    await expect(page.getByRole("heading", title(/^We read \d+ settings and missed/))).toBeVisible();
    const main = page.getByRole("main");
    await expect(main).toContainText("Nothing we missed is counted as fine");
    await expect(main).toContainText("Names of all buckets");
    await expect(main).toContainText("Add the permission s3:ListAllMyBuckets to your sign-in.");
    await looksRight(page);
    await page.getByRole("button", { name: "Copy the missing permissions" }).click();
    await expect(page.getByRole("button", { name: "Copied" })).toBeVisible();
    const copied = JSON.parse(await page.evaluate(() => navigator.clipboard.readText()));
    expect(copied.Statement[0].Action).toContain("s3:ListAllMyBuckets");
  });
});

test("the first page is the newest result, and Start leads back to it", async ({ page, app }) => {
  await openAndScan(page, app);
  await expect(page.getByRole("heading", title(/^Done/))).toBeVisible();
  await page.goto(`${app.address}/`);
  await expect(page.getByRole("heading", title(/^We read all/))).toBeVisible();
  await expect(page.getByRole("link", { name: "What we read" })).toHaveAttribute("aria-current", "page");
  await looksRight(page);
  await page.getByRole("button", { name: "Scan again" }).click();
  await expect(page).toHaveURL(`${app.address}/start`);
  await page.getByRole("combobox", { name: "AWS profile on this computer" }).click();
  await page.getByRole("option", { name: /lab/ }).click();
  await expect(page.getByText(/Last read on \d+ December/)).toBeVisible();
  await looksRight(page);
  await page.getByRole("link", { name: "Show that result" }).click();
  await expect(page.getByRole("heading", title(/^We read all/))).toBeVisible();
});

test("a region that was never scanned", async ({ page, app }) => {
  await page.goto(app.link);
  await page.goto(`${app.address}/a/aws:111122223333/eu-west-1/read`);
  await expect(page.getByRole("heading", title("Nothing was scanned here yet"))).toBeVisible();
  await looksRight(page);
});
