// End-to-end test runner for blood-crypto's wasm32-unknown-unknown build
// against real Web Crypto API + WebAssembly JSPI.
//
// Usage:
//   node wasm/webcrypto_test.mjs <path-to-smoke.wasm>
// (On Node < 23, pass --experimental-wasm-jspi.)

import { readFile } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'
import { dirname, resolve } from 'node:path'
import { bloodCrypto } from './webcrypto.mjs'

const here = dirname(fileURLToPath(import.meta.url))
const wasmPath = resolve(process.argv[2] ?? `${here}/smoke/smoke.wasm`)

const bytes = await readFile(wasmPath)
const crypto = await bloodCrypto()
console.log(`WebCrypto capabilities: ${JSON.stringify(crypto.capabilities)}`)

if (!crypto.capabilities.random || !crypto.capabilities.subtle || !crypto.capabilities.ed25519 || !crypto.capabilities.x25519) {
  throw new Error(`expected full WebCrypto support on Node ${process.version}, got ${JSON.stringify(crypto.capabilities)}`)
}

const { instance } = await WebAssembly.instantiate(bytes, {
  ...crypto.imports,
})
crypto.attach(instance)
instance.exports.__wasm_call_ctors?.()

const run = WebAssembly.promising(instance.exports.smoke_run)
const rc = await run()
if (rc !== 0) {
  throw new Error(`smoke_run failed with code ${rc}`)
}

console.log(`PASS: all blood-crypto WASM WebCrypto & BLAKE3 RFC vectors verified (${bytes.byteLength} bytes)`)
