const assert = require('node:assert/strict');
const fs = require('node:fs');
const {join,resolve} = require('node:path');
const {pathToFileURL} = require('node:url');
const {chromium} = require('playwright');

(async () => {
  const root = resolve('dist/docs');
  const browser = await chromium.launch({executablePath: process.env.TUNNL_SMOKE_CHROMIUM});
  try {
    for (const width of [390, 1366]) {
      const page = await browser.newPage({viewport: {width,height:880}});
      const errors = [];
      page.on('pageerror', err => errors.push(err.message));
      page.on('console', msg => {if(msg.type()==='error')errors.push(msg.text());});
      for (const name of fs.readdirSync(root).filter(n => n.endsWith('.html'))) {
        await page.goto(pathToFileURL(join(root,name)).href);
        assert.ok(await page.locator('main h1').count(),name);
        assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),name);
        const missing = await page.evaluate(() => Array.from(document.querySelectorAll('aside a[href^="#"]')).filter(a => !document.getElementById(a.hash.slice(1))).map(a=>a.hash));
        assert.deepEqual(missing, [], name);
      }
      await page.goto(pathToFileURL(join(root,'index.html')).href);
      if (width<760) {
        await page.getByRole('button',{name:'Menu'}).click();
        await page.getByRole('link',{name:'Troubleshooting',exact:true}).first().click();
        // A click can commit navigation before the deferred search script runs.
        await page.waitForURL(/troubleshooting\.html$/, {waitUntil:'load'});
      }
      await page.keyboard.press('/');
      const search = page.getByRole('searchbox', {name:'Search documentation'});
      assert.ok(await search.evaluate(el => document.activeElement === el), 'Search shortcut did not focus the input');
      await search.fill('TUNNL_ACCOUNT_MONTHLY_BYTES');
      const result = page.locator('#results a').filter({hasText:'Configuration'}).first();
      await result.waitFor({timeout:4000});
      if(process.env.SHOTS)await page.screenshot({path:join(process.env.SHOTS,'docs-'+width+'.png')});
      await result.click();
      await page.waitForURL(/docs-configuration.html/);
      await page.locator('main').getByText('TUNNL_ACCOUNT_MONTHLY_BYTES',{exact:true}).waitFor();
      assert.deepEqual(errors,[]);
      console.log(width,'docs pages, search, navigation and console passed');
      await page.close();
    }
  } finally {await browser.close();}
})().catch(err=>{console.error(err); process.exitCode=1;});
