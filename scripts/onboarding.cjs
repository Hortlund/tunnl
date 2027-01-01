const {chromium} = require('playwright');
const assert = require('node:assert/strict');
const {join} = require('node:path');

(async () => {
  const origin = process.argv[2];
  const browser = await chromium.launch({executablePath: process.env.TUNNL_SMOKE_CHROMIUM});
  try {
    for (const [width, value] of [[1366, 'a'], [360, 'b']]) {
      const context = await browser.newContext({ignoreHTTPSErrors:true, viewport:{width, height:880}});
      await context.addCookies([{name:'__Host-tunnl-account', value, url:origin+'/', secure:true, httpOnly:true}]);
      const page = await context.newPage();
      page.setDefaultTimeout(5000);
      const issues = [];
      page.on('pageerror', err => issues.push(err.message));
      page.on('console', msg => {if (['warning','error'].includes(msg.type())) issues.push(msg.text());});
      await page.goto(origin);
      assert.equal(page.url(), origin + '/');
      assert.match(await page.title(), /My tunnels/);
      const guide = page.locator('#getting-started');
      assert.match(await guide.innerText(), /0 of 3 complete/);
      assert.match(await page.locator('#wizard').innerText(), /^tunnl setup --server relay.relay.test:443$/);
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
      if (process.env.PORTAL_SHOTS) {
        await page.screenshot({path:join(process.env.PORTAL_SHOTS, 'setup-'+width+'.png')});
      }
      await guide.getByRole('button',{name:'Create my token'}).click();
      await page.locator('#secret').waitFor();
      assert.match(await guide.innerText(), /1 of 3 complete/);
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
      await guide.getByRole('link',{name:'check progress'}).click();
      await page.getByText('Your token is ready.',{exact:false}).waitFor();
      assert.equal(await page.locator('#secret').count(),0);
      await guide.locator('summary').click();
      assert.equal(await guide.locator('ol').isVisible(),false);
      assert.deepEqual(issues,[]);
      console.log(width, 'setup, token creation, refresh and collapse passed');
      await context.close();
    }
  } finally {await browser.close();}
})().catch(err => {console.error(err); process.exitCode = 1;});
