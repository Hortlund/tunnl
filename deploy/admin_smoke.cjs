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
  const limits = page.locator("#token-rows tr").filter({hasText: "first"}).getByRole("button", {name: "Limits"});
  await limits.click();
  await page.fill("#policy-fields input[name=monthly]", "10000000");
  await page.click("#policy-form button[type=submit]");
  await page.waitForSelector("#policy-dialog[open]", {state:"detached"});
  await limits.click();
  await page.waitForSelector("#policy-dialog[open]");
  assert.equal(await page.inputValue("#policy-fields input[name=monthly]"), "10000000");
  await page.click("#policy-cancel");
  // Another operator rotates after the row is rendered, before impact is read.
  const csrf = await page.locator('meta[name="csrf-token"]').getAttribute("content");
  await page.route("**/tokens/*/impact", async route => {
    const url = route.request().url();
    const { revision } = await (await page.request.get(url)).json();
    const response = await page.request.post(url.replace(/impact$/, "rotate?revision=" + revision), {
      headers: { "X-CSRF-Token": csrf },
    });
    assert.equal(response.status(), 200);
    await route.continue();
  }, { times: 1 });
  await page.getByRole("button", { name: "Revoke first", exact: true }).click();
  await page.waitForSelector('#toast:text("This token changed")');
  assert.equal(await page.locator("#confirm-dialog[open]").count(), 0);
  // Hold the first impact lookup while another destructive action is clicked.
  let resume;
  const gate = new Promise(resolve => { resume = resolve; });
  let impacts = 0;
  await page.route("**/tokens/*/impact", async route => {
    impacts++;
    await gate;
    await route.continue();
  });
  await Promise.all([
    page.waitForRequest(request => request.url().endsWith("/impact")),
    page.getByRole("button", { name: "Rotate first", exact: true }).click(),
  ]);
  await page.getByRole("button", { name: "Revoke second", exact: true }).click();
  resume();
  await page.waitForSelector("#confirm-dialog[open]");
  assert.equal(await page.textContent("#confirm-title"), "Rotate first?");
  assert.equal(impacts, 1);
  await page.unroute("**/tokens/*/impact");
  // A second mutation must also be blocked after confirmation, while the
  // replacement secret is in flight.
  const rotate = /\/tokens\/[^/]+\/rotate\?revision=.+/;
  let finish;
  const pending = new Promise(resolve => { finish = resolve; });
  await page.route(rotate, async route => {
    await pending;
    await route.continue();
  });
  await Promise.all([page.waitForRequest(rotate), page.click("#confirm-action")]);
  await page.getByRole("button", { name: "Rotate second", exact: true }).click();
  await page.fill("#token-label", "overlap");
  await page.click("#token-form button");
  assert.equal(await page.locator("#confirm-dialog[open]").count(), 0);
  finish();
  await page.waitForSelector("#secret-dialog[open]");
  assert.equal(await page.textContent("#secret-title"), "Save token for first");
  await page.unroute(rotate);
  await page.click("#secret-dialog [value=done]");
  await revokeToken(page, "first");
  // Another operator revokes the remaining token before its preview loads.
  await page.route("**/tokens/*/impact", async route => {
    const url = route.request().url();
    const { revision } = await (await page.request.get(url)).json();
    const response = await page.request.delete(url.replace(/\/impact$/, "?revision=" + revision), {
      headers: { "X-CSRF-Token": csrf },
    });
    assert.equal(response.status(), 204);
    await route.continue();
  }, { times: 1 });
  const removed = page.getByRole("button", { name: "Rotate second", exact: true });
  await removed.click();
  await page.waitForSelector('#toast:text("managed token was not found")');
  assert.equal(await removed.count(), 0);
  assert.equal(await page.locator("#confirm-dialog[open]").count(), 0);
}

async function checkClientSetup(page) {
  const command = page.locator("#copy-command");
  assert.equal(await page.inputValue("#setup-relay"), "relay.tunnl.test:443");
  assert.equal(await page.textContent("#dns-relay-name"), "relay.tunnl.test");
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

async function checkHistorySelection(page) {
  const button = page.locator("#tunnel-rows").getByRole("button", { name: "Requests" });
  const history = /\/tunnels\/upgrade\/requests\?/;
  for (const dismiss of [false, true]) {
    let resume;
    const gate = new Promise(resolve => { resume = resolve; });
    await page.route(history, async route => {
      await gate;
      await route.fulfill({ json: [] });
    }, { times: 1 });
    const [first] = await Promise.all([page.waitForRequest(history), button.click()]);
    await button.click();
    await page.waitForSelector("#requests-dialog[open]");
    assert.match(await page.textContent("#requests-list"), /GET · 200/);
    if (dismiss) await page.click("#requests-dialog button");
    const finished = page.waitForEvent("requestfinished", request => request === first);
    resume();
    await finished;
    await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    assert.equal(await page.locator("#requests-dialog[open]").count(), dismiss ? 0 : 1);
    assert.match(await page.textContent("#requests-list"), /GET · 200/);
    if (!dismiss) await page.click("#requests-dialog button");
  }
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
    await checkHistorySelection(page);
    await release.waitFor();
    assert(await release.isDisabled());
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));

    await page.click("[data-page=access]");
    await checkClientSetup(page);
    await Promise.all([
      page.waitForResponse(response => response.url().includes("/api/v1/accounts?after=")),
      page.waitForResponse(response => response.url().endsWith("/api/v1/audit")),
      page.click("#refresh"),
    ]);
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.click("#service-controls");
    await page.fill("#policy-fields textarea", "Test maintenance");
    await page.getByLabel("Pause new registrations").check();
    await page.click("#policy-form button[type=submit]");
    await page.waitForSelector("#policy-dialog[open]", {state:"detached"});
    await page.click("#service-controls");
    await page.waitForSelector("#policy-dialog[open]");
    assert.equal(await page.inputValue("#policy-fields textarea"), "Test maintenance");
    assert(await page.getByLabel("Pause new registrations").isChecked());
    await page.fill("#policy-fields textarea", "");
    await page.getByLabel("Pause new registrations").uncheck();
    await page.click("#policy-form button[type=submit]");
    await page.waitForSelector("#policy-dialog[open]", {state:"detached"});
    await checkTokenCopy(page);
    await revokeToken(page, "smoke");
    await page.click("[data-page=tunnels]");
    await copy.waitFor({ state: "detached" });
    for (const selector of ["#tunnels-empty", "#overview-tunnels-empty"]) {
      const message = await page.textContent(selector);
      assert.match(message, /tunnl --version.*v0\.3\.0 or newer/);
      assert.doesNotMatch(message, /tunnl doctor/);
    }
    const visitor = page.locator("#reservation-rows").getByRole("button", {name:"Access"});
    await visitor.click();
    await page.fill("#policy-fields input[name=allow]", "127.0.0.1/32");
    await page.click("#policy-form button[type=submit]");
    await page.waitForSelector("#policy-dialog[open]", {state:"detached"});
    await visitor.click();
    await page.waitForSelector("#policy-dialog[open]");
    assert.equal(await page.inputValue("#policy-fields input[name=allow]"), "127.0.0.1/32");
    await page.click("#policy-cancel");
    // Simulate a stale confirmation and verify the dashboard refreshes
    // without automatically retrying the destructive operation.
    await page.route("**/reservations/upgrade?*", async route => {
      const url = new URL(route.request().url());
      assert(url.searchParams.get("revision"));
      url.searchParams.set("revision", "stale");
      await route.continue({ url: url.href });
    }, { times: 1 });
    await release.click();
    await page.click("#confirm-action");
    await page.waitForSelector('#toast:text("reservation changed")');
    assert(await release.isEnabled());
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
