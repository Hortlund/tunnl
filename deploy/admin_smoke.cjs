// Only run from upgrade_smoke.py against its disposable, loopback-only project.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const { chromium } = require("playwright");

async function revokeToken(page, label) {
  const revoke = page.getByRole("button", { name: `Revoke ${label}`, exact: true });
  await revoke.click();
  await page.click("#confirm-action");
  await revoke.waitFor({ state: "detached" });
}

async function checkTokenCopy(page) {
  async function createToken(label) {
    await page.fill("#token-label", label);
    await page.click("#token-form button");
    await page.waitForSelector("#secret-dialog[open]");
  }

  await createToken("first");
  await page.evaluate(() => {
    const write = navigator.clipboard.writeText;
    navigator.clipboard.writeText = text => {
      navigator.clipboard.writeText = write;
      return new Promise(resolve => {
        window.finishCopy = () => resolve(write(text));
      });
    };
  });
  await page.click("#copy-secret");
  await page.click("#secret-dialog [value=done]");
  await createToken("second");
  await page.evaluate(() => window.finishCopy());
  assert.equal(await page.textContent("#copy-feedback"), "");
  await page.click("#copy-secret");
  await page.waitForSelector('#copy-feedback:text("Token copied")');
  assert(await page.evaluate(() => window.copied === document.querySelector("#created-secret").textContent));
  await page.click("#secret-dialog [value=done]");
  await page.waitForFunction(() => !document.querySelector("#created-secret").textContent);
  await revokeToken(page, "first");
  await revokeToken(page, "second");
}

async function checkClientSetup(page) {
  const command = page.locator("#copy-command");
  assert.equal(await page.inputValue("#setup-relay"), "relay.tunnl.test:443");
  await page.fill("#setup-relay", "invalid address:443");
  assert(await command.isDisabled());
  await page.fill("#setup-relay", "relay.example.test:8443");
  await page.fill("#setup-port", "65536");
  assert(await command.isDisabled());
  await page.fill("#setup-port", "5173");
  await Promise.all([
    page.waitForResponse(response => response.url().endsWith("/api/v1/status")),
    page.click("#refresh"),
  ]);
  await command.click();
  assert.equal(await page.evaluate(() => window.copied), "tunnl configure --server relay.example.test:8443 --port 5173");
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  assert.match(await page.textContent(".client-setup"), /tunnl --version.*v0\.3\.0 or newer.*v0\.1\.0.*public.*tunnl doctor/s);
}

async function smoke() {
  const address = process.argv[2];
  assert.match(address, /^127\.0\.0\.1:\d+$/);
  const browser = await chromium.launch({ executablePath: process.env.TUNNL_SMOKE_CHROMIUM || undefined });
  try {
    const page = await browser.newPage({ viewport: { width: 390, height: 844 }, reducedMotion: "reduce" });
    page.setDefaultTimeout(10000);
    const errors = [];
    page.on("pageerror", error => errors.push(error.message));
    await page.addInitScript(() => {
      Object.defineProperty(navigator, "clipboard", { value: { writeText: async text => { window.copied = text; } } });
    });
    await page.goto(`http://${address}/`);
    await page.fill("#token", fs.readFileSync(0, "utf8"));
    await page.click("button[type=submit]");
    await page.waitForSelector('#live-label:text("Live")');
    await page.click("[data-page=tunnels]");
    const copy = page.locator("#tunnel-rows").getByRole("button", { name: "Copy URL for upgrade" });
    const release = page.getByRole("button", { name: "Release upgrade" });
    await copy.click();
    assert.equal(await page.evaluate(() => window.copied), "https://upgrade.tunnl.test");
    await release.waitFor();
    assert(await release.isDisabled());
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));

    await page.click("[data-page=access]");
    await checkClientSetup(page);
    await page.setViewportSize({ width: 1440, height: 900 });
    await checkTokenCopy(page);
    await revokeToken(page, "smoke");
    await page.click("[data-page=tunnels]");
    await copy.waitFor({ state: "detached" });
    for (const selector of ["#tunnels-empty", "#overview-tunnels-empty"]) {
      const message = await page.textContent(selector);
      assert.match(message, /tunnl --version.*v0\.3\.0 or newer/);
      assert.doesNotMatch(message, /tunnl doctor/);
    }
    await release.click();
    await page.click("#confirm-action");
    await release.waitFor({ state: "detached" });
    await page.waitForSelector("#reservations-empty:visible");
    assert.match(await page.textContent("#reservations-empty"), /tunnl --port 3001 --domain demo/);
    await page.click("#logout");
    await page.waitForURL("**/login");
    assert.deepEqual(errors, []);
  } finally {
    await browser.close();
  }
}

smoke().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
