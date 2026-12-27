// Browser test runner for blood-crypto wasm32-unknown-unknown build using
// Playwright against real Web Crypto API + WebAssembly JSPI.
//
// Usage:
//   node wasm/browser_test.mjs <path-to-smoke.wasm> [--browsers chromium,webkit]

import { createServer } from 'node:http'
import { readFile } from 'node:fs/promises'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { createRequire } from 'node:module'

const require = createRequire(import.meta.url)
const { chromium, webkit } = require('playwright')

const here = dirname(fileURLToPath(import.meta.url))
const args = process.argv.slice(2)
let wasmPath = resolve(`${here}/smoke/smoke.wasm`)
let browserNames = ['chromium', 'webkit']

for (let i = 0; i < args.length; i++) {
  if (args[i] === '--browsers' && args[i + 1]) {
    browserNames = args[++i].split(',').map((s) => s.trim()).filter(Boolean)
  } else if (!args[i].startsWith('--')) {
    wasmPath = resolve(args[i])
  }
}

const [wasmBytes, webcryptoJs] = await Promise.all([
  readFile(wasmPath),
  readFile(resolve(`${here}/webcrypto.mjs`), 'utf8'),
])

const html = `<!doctype html>
<html>
<head><meta charset="utf-8"><title>blood-crypto browser test</title></head>
<body>
<script type="module">
import { bloodCrypto } from '/webcrypto.mjs'

window.__runBloodCrypto = async () => {
  const jspi = typeof WebAssembly.Suspending === 'function' && typeof WebAssembly.promising === 'function'
  if (!jspi) {
    return { ok: false, skipped: true, reason: 'no WebAssembly JSPI' }
  }
  const resp = await fetch('/smoke.wasm')
  const bytes = await resp.arrayBuffer()
  const crypto = await bloodCrypto()
  const { instance } = await WebAssembly.instantiate(bytes, { ...crypto.imports })
  crypto.attach(instance)
  instance.exports.__wasm_call_ctors?.()
  const run = WebAssembly.promising(instance.exports.smoke_run)
  const rc = await run()
  return { ok: rc === 0, rc, bytes: bytes.byteLength, capabilities: crypto.capabilities }
}
</script>
</body>
</html>`

const server = createServer((req, res) => {
  if (req.url === '/') {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
    res.end(html)
  } else if (req.url === '/webcrypto.mjs') {
    res.writeHead(200, { 'content-type': 'application/javascript; charset=utf-8' })
    res.end(webcryptoJs)
  } else if (req.url === '/smoke.wasm') {
    res.writeHead(200, { 'content-type': 'application/wasm' })
    res.end(wasmBytes)
  } else {
    res.writeHead(404)
    res.end('not found')
  }
})

await new Promise((r) => server.listen(0, '127.0.0.1', r))
const { port } = server.address()
const url = `http://127.0.0.1:${port}/`
const engines = { chromium, webkit }

let passed = 0
try {
  for (const name of browserNames) {
    const engine = engines[name]
    if (!engine) {
      throw new Error(`unknown browser: ${name}`)
    }
    const browser = await engine.launch()
    try {
      const page = await browser.newPage()
      const errors = []
      page.on('pageerror', (err) => errors.push(err.message))
      await page.goto(url, { waitUntil: 'networkidle' })
      const result = await page.evaluate(() => window.__runBloodCrypto())
      if (errors.length > 0) {
        throw new Error(`${name} pageerror: ${errors.join('; ')}`)
      }
      if (result.skipped) {
        console.log(`SKIP [${name}]: ${result.reason}`)
        continue
      }
      if (!result.ok) {
        throw new Error(`${name} smoke_run failed: ${JSON.stringify(result)}`)
      }
      passed++
      console.log(`PASS [${name}]: blood-crypto WASM WebCrypto & BLAKE3 verified (${result.bytes} bytes, caps=${JSON.stringify(result.capabilities)})`)
    } finally {
      await browser.close()
    }
  }
  if (passed === 0) {
    throw new Error('no browser executed the WebCrypto/JSPI smoke test')
  }
} finally {
  server.close()
}
