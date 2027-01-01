// Called by TestVitePreview. Both Vite and the relay bind only on loopback.
const { chromium } = require('playwright')
const { createHash, X509Certificate } = require('node:crypto')
const { readFileSync, writeFileSync } = require('node:fs')
const { join } = require('node:path')
const { pathToFileURL } = require('node:url')
const { setTimeout: delay } = require('node:timers/promises')

async function main() {
  const { createServer } = await import(pathToFileURL(require.resolve('vite')))
  const [root, relay, cert] = process.argv.slice(2)
  const host = 'preview.tunnl.test'
  const port = Number(relay.split(':')[1])
  const publicURL = `https://${host}:${port}/`
  const key = new X509Certificate(readFileSync(cert)).publicKey
  const pin = createHash('sha256').update(key.export({ type: 'spki', format: 'der' })).digest('base64')
  writeFileSync(join(root, 'index.html'), '<div id="status"></div><script type="module" src="/main.js"></script>')
  writeFileSync(join(root, 'main.js'), `
    import { text } from './message.js'
    const render = value => document.querySelector('#status').textContent = value
    render(text)
    if (import.meta.hot) import.meta.hot.accept('./message.js', next => render(next.text))
  `)
  const edit = text => writeFileSync(join(root, 'message.js'), `export const text = '${text}'\n`)
  edit('before')
  const vite = await createServer({
    root, configFile: false, envFile: false, logLevel: 'error',
    server: {
      host: '127.0.0.1', port: 0,
      allowedHosts: [host], hmr: { protocol: 'wss', host, clientPort: port },
    },
  })
  let browser
  try {
    await vite.listen()
    console.log(`listening 127.0.0.1:${vite.httpServer.address().port}`)
    await new Promise(resolve => process.stdin.once('data', resolve))
    process.stdin.pause()
    browser = await chromium.launch({
      executablePath: process.env.TUNNL_SMOKE_CHROMIUM || undefined,
      args: [`--host-resolver-rules=MAP ${host} 127.0.0.1`, '--no-proxy-server', `--ignore-certificate-errors-spki-list=${pin}`],
    })
    const page = await browser.newPage()
    let connected = 0
    const invalid = []
    page.on('websocket', ws => {
      if (!ws.url().startsWith(`wss://${host}:${port}/`)) {
        invalid.push(new URL(ws.url()).origin)
        return
      }
      ws.on('framereceived', ({ payload }) => {
        if (typeof payload === 'string' && JSON.parse(payload).type === 'connected') connected++
      })
    })
    async function update(round, text) {
      for (let i = 0; i < 250 && connected < round; i++) await delay(100)
      if (connected < round || invalid.length) throw Error(`Missing public WSS handshake ${round}, unexpected hosts ${invalid}`)
      const stamp = await page.evaluate(() => performance.timeOrigin)
      edit(text)
      await page.getByText(text, { exact: true }).waitFor({ timeout: 10000 })
      if (stamp !== await page.evaluate(() => performance.timeOrigin)) throw Error('Expected HMR, got full page reload')
      console.log(`round ${round} received a hot module update over WSS`)
    }
    await page.goto(publicURL)
    await update(1, 'quic')
    console.log('switch transport')
    await update(2, 'fallback')
  } finally {
    await browser?.close()
    await vite.close()
  }
}

main().catch(error => {
  console.error(error)
  process.exitCode = 1
})
