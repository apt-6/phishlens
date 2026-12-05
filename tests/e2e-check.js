const { chromium } = require(process.env.PLAYWRIGHT_PATH || "/tmp/opencode/pw/node_modules/playwright");

const BASE = process.env.BASE || "http://127.0.0.1:8092/";
const results = [];
function check(name, ok, detail) {
  results.push({ name, ok });
  console.log(`${ok ? "ok  " : "FAIL"} ${name}${detail ? " — " + detail : ""}`);
}

(async () => {
  const browser = await chromium.launch();
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const page = await context.newPage();

  const external = [];
  page.on("request", (request) => {
    const url = request.url();
    if (!url.startsWith(BASE) && !url.startsWith("data:")) external.push(url);
  });
  page.on("pageerror", (error) => check("no page error", false, error.message));

  await page.goto(BASE, { waitUntil: "networkidle" });

  check("title", (await page.title()).includes("PHISHLENS"));
  check("empty state visible", await page.locator("#empty").isVisible());
  check("result hidden initially", await page.locator("#result").isHidden());

  // Clean URL
  await page.fill("#url", "https://www.torproject.org/download/");
  await page.waitForTimeout(350);
  check("result appears", await page.locator("#result").isVisible());
  check(
    "clean verdict",
    (await page.locator("#verdict-label").textContent()).trim() === "clean",
    await page.locator("#verdict-label").textContent()
  );
  check("score is zero", (await page.locator("#score-value").textContent()) === "0");

  // Homoglyph URL from the samples
  await page.locator('.sample[data-url^="https://\u0440\u0430\u0443\u0440\u0430"]').click();
  await page.waitForTimeout(300);
  const homoglyphVerdict = (await page.locator("#verdict-label").textContent()).trim();
  check("lookalike verdict is not clean", homoglyphVerdict !== "clean", homoglyphVerdict);
  check(
    "display host shown",
    await page.locator("#display-host").isVisible()
  );
  check(
    "findings rendered",
    (await page.locator("#findings .finding").count()) >= 2,
    String(await page.locator("#findings .finding").count())
  );
  check(
    "anatomy has a domain segment",
    (await page.locator("#url-anatomy .seg-domain").count()) >= 1
  );

  // Userinfo trick
  await page.fill("#url", "https://paypal.com@evil.example/login");
  await page.waitForTimeout(300);
  const text = await page.locator("#findings").textContent();
  check("userinfo flagged", /before '@'/i.test(text) || /Credentials/i.test(text));
  check("registrable domain is evil.example", (await page.locator("#meta-domain").textContent()) === "evil.example");

  // Invalid input
  await page.fill("#url", "   ");
  await page.waitForTimeout(300);
  check("empty input returns to empty state", await page.locator("#empty").isVisible());

  // Batch
  await page.locator("#tab-batch").click();
  await page.waitForTimeout(100);
  check("batch panel visible", await page.locator("#panel-batch").isVisible());
  await page.fill("#batch-input", "https://example.com/\nhttps://paypa1.com/login\nhttps://example.com/\nhttps://bit.ly/x");
  await page.locator("#batch-run").click();
  await page.waitForTimeout(200);
  check(
    "batch deduplicates",
    (await page.locator("#batch-results tr").count()) === 3,
    String(await page.locator("#batch-results tr").count())
  );
  check(
    "batch sorted by risk",
    (await page.locator("#batch-results tr .url-cell").first().textContent()).includes("paypa1"),
    await page.locator("#batch-results tr .url-cell").first().textContent()
  );
  check("batch summary", /danger|suspicious|caution/.test(await page.locator("#batch-summary").textContent()));
  check("export enabled", !(await page.locator("#batch-export-csv").isDisabled()));

  // Tabs
  await page.locator("#tab-about").click();
  await page.waitForTimeout(100);
  check("about panel visible", await page.locator("#panel-about").isVisible());
  check("about hash", page.url().endsWith("#about"), page.url());

  // Keyboard shortcut
  await page.locator("#tab-inspect").click();
  await page.keyboard.press("/");
  check("slash focuses input", (await page.evaluate(() => document.activeElement.id)) === "url");

  // Mobile
  const mobile = await browser.newContext({ viewport: { width: 390, height: 844 }, isMobile: true });
  const mpage = await mobile.newPage();
  await mpage.goto(BASE, { waitUntil: "networkidle" });
  await mpage.fill("#url", "https://раураӏ.com/login");
  await mpage.waitForTimeout(400);
  const overflow = await mpage.evaluate(
    () => document.documentElement.scrollWidth - document.documentElement.clientWidth
  );
  check("no mobile horizontal overflow", overflow <= 0, String(overflow));
  await mpage.screenshot({ path: "/tmp/opencode/phishlens-mobile.png" });
  await mobile.close();

  check("no external requests", external.length === 0, external.slice(0, 3).join(", "));

  await page.screenshot({ path: "/tmp/opencode/phishlens-desktop.png" });
  await browser.close();

  const failed = results.filter((item) => !item.ok);
  console.log(`\n${results.length - failed.length}/${results.length} checks passed`);
  process.exit(failed.length ? 1 : 0);
})().catch((error) => {
  console.error(error);
  process.exit(1);
});
