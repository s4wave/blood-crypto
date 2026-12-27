// webcrypto.mjs bridges blood-crypto's wasm32-unknown-unknown imports to the
// standard Web Crypto API via WebAssembly JavaScript Promise Integration (JSPI).
//
//   const crypto = await bloodCrypto()
//   const { instance } = await WebAssembly.instantiate(bytes, {
//     ...tasks.imports,
//     ...crypto.imports,
//   })
//   crypto.attach(instance)
//
// Every async crypto.subtle call is wrapped with WebAssembly.Suspending so Blood
// code calls blood_crypto synchronously inside any WebAssembly.promising or
// bloodTasks().call(...) invocation. Zero external dependencies.

const OK = 0
const ERR_UNAVAILABLE = -1
const ERR_INVALID = -2
const ERR_FAILED = -3
const ERR_REFUSED = -4

const BACKEND_NONE = 0
const BACKEND_WEBCRYPTO = 5
const HAS_WEBCRYPTO = 1 << 5

const CAP_RANDOM = 1
const CAP_SHA256 = 2
const CAP_SHA512 = 3
const CAP_SHA1 = 4
const CAP_HMAC_SHA256 = 5
const CAP_HKDF_SHA256 = 6
const CAP_ED25519 = 8
const CAP_X25519 = 9
const CAP_AES256_GCM = 11

const DIGEST_SHA256 = 1
const DIGEST_SHA1 = 2
const DIGEST_SHA512 = 3

const AEAD_AES256_GCM = 2

const KEY_SIZE = 32
const SIGNATURE_SIZE = 64
const NONCE_SIZE = 12
const TAG_SIZE = 16
const SHA256_SIZE = 32
const RANDOM_CHUNK = 65536
const INT_MAX = 0x7fffffff

// RFC 8410 OneAsymmetricKey (PKCS#8) prefixes for 32-byte raw seeds/scalars.
const ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
])
const X25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20,
])

// wrapPkcs8 builds a 48-byte DER PKCS#8 buffer around a 32-byte raw key.
function wrapPkcs8(prefix, rawKey) {
  const der = new Uint8Array(48)
  der.set(prefix, 0)
  der.set(rawKey, 16)
  return der
}

// decodeBase64Url decodes an unpadded base64url string without Node Buffer.
function decodeBase64Url(s) {
  const padded = s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4)
  const bin = atob(padded)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

function isAllZero(bytes) {
  let acc = 0
  for (let i = 0; i < bytes.length; i++) acc |= bytes[i]
  return acc === 0
}

function digestSpec(kind) {
  if (kind === DIGEST_SHA256) return { name: 'SHA-256', length: 32 }
  if (kind === DIGEST_SHA1) return { name: 'SHA-1', length: 20 }
  if (kind === DIGEST_SHA512) return { name: 'SHA-512', length: 64 }
  return null
}

async function probeAlgorithm(subtle, prefix, name, usage) {
  if (!subtle) return false
  const probe = new Uint8Array(KEY_SIZE)
  probe[0] = 1
  const der = wrapPkcs8(prefix, probe)
  try {
    await subtle.importKey('pkcs8', der, { name }, false, [usage])
    return true
  } catch {
    return false
  } finally {
    der.fill(0)
  }
}

export async function bloodCrypto({ crypto: cryptoObj = globalThis.crypto } = {}) {
  if (!WebAssembly.Suspending) {
    throw new Error('this host cannot run blood-crypto: it lacks WebAssembly JavaScript Promise Integration')
  }

  const hasRandom = typeof cryptoObj?.getRandomValues === 'function'
  const subtle = cryptoObj?.subtle ?? null
  const hasSubtle = subtle !== null
  const hasEd25519 = await probeAlgorithm(subtle, ED25519_PKCS8_PREFIX, 'Ed25519', 'sign')
  const hasX25519 = await probeAlgorithm(subtle, X25519_PKCS8_PREFIX, 'X25519', 'deriveBits')

  let memory = null

  // requireMemory returns the attached module's linear memory.
  const requireMemory = () => {
    if (!memory) throw new Error('bloodCrypto: call attach(instance) before invoking WASM exports')
    return memory
  }

  // copyIn snapshots WASM bytes into an independent Uint8Array before any await.
  const copyIn = (ptr, len) => {
    const ulen = len >>> 0
    if (ulen === 0) return new Uint8Array(0)
    const uptr = ptr >>> 0
    return new Uint8Array(requireMemory().buffer, uptr, ulen).slice()
  }

  // writeOut writes bytes back to WASM memory, re-reading memory.buffer after awaits.
  const writeOut = (ptr, bytes) => {
    if (bytes.byteLength === 0) return
    new Uint8Array(requireMemory().buffer, ptr >>> 0, bytes.byteLength).set(bytes)
  }

  // zeroOut wipes a WASM output range, re-reading memory.buffer after awaits.
  const zeroOut = (ptr, len) => {
    const ulen = len >>> 0
    if (ulen === 0) return
    new Uint8Array(requireMemory().buffer, ptr >>> 0, ulen).fill(0)
  }

  const backendFor = (cap) => {
    switch (cap >>> 0) {
      case CAP_RANDOM:
        return hasRandom ? BACKEND_WEBCRYPTO : BACKEND_NONE
      case CAP_SHA256:
      case CAP_SHA512:
      case CAP_SHA1:
      case CAP_HMAC_SHA256:
      case CAP_HKDF_SHA256:
      case CAP_AES256_GCM:
        return hasSubtle ? BACKEND_WEBCRYPTO : BACKEND_NONE
      case CAP_ED25519:
        return hasEd25519 ? BACKEND_WEBCRYPTO : BACKEND_NONE
      case CAP_X25519:
        return hasX25519 ? BACKEND_WEBCRYPTO : BACKEND_NONE
      default:
        return BACKEND_NONE
    }
  }

  const suspending = (fn) => new WebAssembly.Suspending(fn)

  return {
    imports: {
      blood_crypto: {
        bc_available_backends: () => (hasRandom || hasSubtle ? HAS_WEBCRYPTO : 0),
        bc_backend_for: backendFor,

        bc_random: (outPtr, outLen) => {
          const len = outLen >>> 0
          if (len === 0) return OK
          if (!hasRandom) return ERR_UNAVAILABLE
          const ptr = outPtr >>> 0
          const view = new Uint8Array(requireMemory().buffer)
          for (let off = 0; off < len; off += RANDOM_CHUNK) {
            const chunk = Math.min(RANDOM_CHUNK, len - off)
            cryptoObj.getRandomValues(view.subarray(ptr + off, ptr + off + chunk))
          }
          return OK
        },

        bc_digest: suspending(async (kind, dataPtr, dataLen, outPtr, outLen) => {
          const spec = digestSpec(kind >>> 0)
          if (!spec || (outLen >>> 0) !== spec.length) return ERR_INVALID
          if (!hasSubtle) return ERR_UNAVAILABLE
          const data = copyIn(dataPtr, dataLen)
          try {
            const digest = new Uint8Array(await subtle.digest(spec.name, data))
            if (digest.byteLength !== spec.length) {
              zeroOut(outPtr, outLen)
              return ERR_FAILED
            }
            writeOut(outPtr, digest)
            return OK
          } catch {
            zeroOut(outPtr, outLen)
            return ERR_FAILED
          }
        }),

        bc_hmac_sha256: suspending(async (keyPtr, keyLen, dataPtr, dataLen, outPtr, outLen) => {
          const klen = keyLen >>> 0
          if (klen === 0 || klen > INT_MAX || (outLen >>> 0) !== SHA256_SIZE) return ERR_INVALID
          if (!hasSubtle) return ERR_UNAVAILABLE
          const keyBytes = copyIn(keyPtr, keyLen)
          const data = copyIn(dataPtr, dataLen)
          try {
            const key = await subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
            const mac = new Uint8Array(await subtle.sign('HMAC', key, data))
            if (mac.byteLength !== SHA256_SIZE) {
              zeroOut(outPtr, outLen)
              return ERR_FAILED
            }
            writeOut(outPtr, mac)
            return OK
          } catch {
            zeroOut(outPtr, outLen)
            return ERR_FAILED
          } finally {
            keyBytes.fill(0)
          }
        }),

        bc_hkdf_sha256: suspending(async (saltPtr, saltLen, ikmPtr, ikmLen, infoPtr, infoLen, outPtr, outLen) => {
          const slen = saltLen >>> 0
          const ilen = ikmLen >>> 0
          const nlen = infoLen >>> 0
          const olen = outLen >>> 0
          if (ilen === 0 || ilen > INT_MAX || slen > INT_MAX || nlen > 1024 || olen === 0 || olen > 255 * SHA256_SIZE) {
            return ERR_INVALID
          }
          if (!hasSubtle) return ERR_UNAVAILABLE
          const salt = copyIn(saltPtr, saltLen)
          const ikm = copyIn(ikmPtr, ikmLen)
          const info = copyIn(infoPtr, infoLen)
          try {
            const key = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits'])
            const bits = new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, key, olen * 8))
            if (bits.byteLength !== olen) {
              zeroOut(outPtr, outLen)
              return ERR_FAILED
            }
            writeOut(outPtr, bits)
            return OK
          } catch {
            zeroOut(outPtr, outLen)
            return ERR_FAILED
          } finally {
            ikm.fill(0)
          }
        }),

        bc_ed25519_public: suspending(async (seedPtr, seedLen, outPtr, outLen) => {
          if ((seedLen >>> 0) !== KEY_SIZE || (outLen >>> 0) !== KEY_SIZE) return ERR_INVALID
          if (!hasEd25519) return ERR_UNAVAILABLE
          const seed = copyIn(seedPtr, seedLen)
          const der = wrapPkcs8(ED25519_PKCS8_PREFIX, seed)
          try {
            const priv = await subtle.importKey('pkcs8', der, { name: 'Ed25519' }, true, ['sign'])
            const jwk = await subtle.exportKey('jwk', priv)
            const pub = decodeBase64Url(jwk.x)
            if (pub.byteLength !== KEY_SIZE) {
              zeroOut(outPtr, outLen)
              return ERR_FAILED
            }
            writeOut(outPtr, pub)
            return OK
          } catch {
            zeroOut(outPtr, outLen)
            return ERR_FAILED
          } finally {
            seed.fill(0)
            der.fill(0)
          }
        }),

        bc_ed25519_sign: suspending(async (seedPtr, seedLen, msgPtr, msgLen, outPtr, outLen) => {
          if ((seedLen >>> 0) !== KEY_SIZE || (outLen >>> 0) !== SIGNATURE_SIZE) return ERR_INVALID
          if (!hasEd25519) return ERR_UNAVAILABLE
          const seed = copyIn(seedPtr, seedLen)
          const msg = copyIn(msgPtr, msgLen)
          const der = wrapPkcs8(ED25519_PKCS8_PREFIX, seed)
          try {
            const priv = await subtle.importKey('pkcs8', der, { name: 'Ed25519' }, false, ['sign'])
            const sig = new Uint8Array(await subtle.sign({ name: 'Ed25519' }, priv, msg))
            if (sig.byteLength !== SIGNATURE_SIZE) {
              zeroOut(outPtr, outLen)
              return ERR_FAILED
            }
            writeOut(outPtr, sig)
            return OK
          } catch {
            zeroOut(outPtr, outLen)
            return ERR_FAILED
          } finally {
            seed.fill(0)
            der.fill(0)
          }
        }),

        bc_ed25519_verify: suspending(async (keyPtr, keyLen, msgPtr, msgLen, sigPtr, sigLen) => {
          if ((keyLen >>> 0) !== KEY_SIZE || (sigLen >>> 0) !== SIGNATURE_SIZE) return ERR_INVALID
          if (!hasEd25519) return ERR_UNAVAILABLE
          const keyBytes = copyIn(keyPtr, keyLen)
          const msg = copyIn(msgPtr, msgLen)
          const sig = copyIn(sigPtr, sigLen)
          try {
            const pub = await subtle.importKey('raw', keyBytes, { name: 'Ed25519' }, false, ['verify'])
            const ok = await subtle.verify({ name: 'Ed25519' }, pub, sig, msg)
            return ok ? OK : ERR_REFUSED
          } catch {
            return ERR_REFUSED
          }
        }),

        bc_x25519_public: suspending(async (keyPtr, keyLen, outPtr, outLen) => {
          if ((keyLen >>> 0) !== KEY_SIZE || (outLen >>> 0) !== KEY_SIZE) return ERR_INVALID
          if (!hasX25519) return ERR_UNAVAILABLE
          const scalar = copyIn(keyPtr, keyLen)
          const der = wrapPkcs8(X25519_PKCS8_PREFIX, scalar)
          try {
            const priv = await subtle.importKey('pkcs8', der, { name: 'X25519' }, true, ['deriveBits'])
            const jwk = await subtle.exportKey('jwk', priv)
            const pub = decodeBase64Url(jwk.x)
            if (pub.byteLength !== KEY_SIZE) {
              zeroOut(outPtr, outLen)
              return ERR_FAILED
            }
            writeOut(outPtr, pub)
            return OK
          } catch {
            zeroOut(outPtr, outLen)
            return ERR_FAILED
          } finally {
            scalar.fill(0)
            der.fill(0)
          }
        }),

        bc_x25519_shared: suspending(async (keyPtr, keyLen, peerPtr, peerLen, outPtr, outLen) => {
          if ((keyLen >>> 0) !== KEY_SIZE || (peerLen >>> 0) !== KEY_SIZE || (outLen >>> 0) !== KEY_SIZE) return ERR_INVALID
          if (!hasX25519) return ERR_UNAVAILABLE
          const scalar = copyIn(keyPtr, keyLen)
          const peerBytes = copyIn(peerPtr, peerLen)
          const der = wrapPkcs8(X25519_PKCS8_PREFIX, scalar)
          try {
            const priv = await subtle.importKey('pkcs8', der, { name: 'X25519' }, false, ['deriveBits'])
            const peer = await subtle.importKey('raw', peerBytes, { name: 'X25519' }, false, [])
            const shared = new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: peer }, priv, KEY_SIZE * 8))
            if (shared.byteLength !== KEY_SIZE || isAllZero(shared)) {
              zeroOut(outPtr, outLen)
              return ERR_REFUSED
            }
            writeOut(outPtr, shared)
            return OK
          } catch {
            zeroOut(outPtr, outLen)
            return ERR_REFUSED
          } finally {
            scalar.fill(0)
            der.fill(0)
          }
        }),

        bc_aead_seal: suspending(async (kind, keyPtr, keyLen, noncePtr, nonceLen, adPtr, adLen, inPtr, inLen, outPtr, outLen) => {
          if ((kind >>> 0) !== AEAD_AES256_GCM) return ERR_UNAVAILABLE
          const ilen = inLen >>> 0
          const olen = outLen >>> 0
          if ((keyLen >>> 0) !== KEY_SIZE || (nonceLen >>> 0) !== NONCE_SIZE || (adLen >>> 0) > INT_MAX ||
              ilen > INT_MAX - TAG_SIZE || olen !== ilen + TAG_SIZE) {
            return ERR_INVALID
          }
          if (!hasSubtle) return ERR_UNAVAILABLE
          const keyBytes = copyIn(keyPtr, keyLen)
          const nonce = copyIn(noncePtr, nonceLen)
          const ad = copyIn(adPtr, adLen)
          const plain = copyIn(inPtr, inLen)
          try {
            const key = await subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, ['encrypt'])
            const sealed = new Uint8Array(
              await subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: ad, tagLength: 128 }, key, plain),
            )
            if (sealed.byteLength !== olen) {
              zeroOut(outPtr, outLen)
              return ERR_FAILED
            }
            writeOut(outPtr, sealed)
            return OK
          } catch {
            zeroOut(outPtr, outLen)
            return ERR_FAILED
          } finally {
            keyBytes.fill(0)
          }
        }),

        bc_aead_open: suspending(async (kind, keyPtr, keyLen, noncePtr, nonceLen, adPtr, adLen, inPtr, inLen, outPtr, outLen) => {
          if ((kind >>> 0) !== AEAD_AES256_GCM) return ERR_UNAVAILABLE
          const ilen = inLen >>> 0
          const olen = outLen >>> 0
          if ((keyLen >>> 0) !== KEY_SIZE || (nonceLen >>> 0) !== NONCE_SIZE || (adLen >>> 0) > INT_MAX ||
              ilen > INT_MAX || ilen < TAG_SIZE || olen !== ilen - TAG_SIZE) {
            return ERR_INVALID
          }
          if (!hasSubtle) return ERR_UNAVAILABLE
          const keyBytes = copyIn(keyPtr, keyLen)
          const nonce = copyIn(noncePtr, nonceLen)
          const ad = copyIn(adPtr, adLen)
          const sealed = copyIn(inPtr, inLen)
          try {
            const key = await subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, ['decrypt'])
            const plain = new Uint8Array(
              await subtle.decrypt({ name: 'AES-GCM', iv: nonce, additionalData: ad, tagLength: 128 }, key, sealed),
            )
            if (plain.byteLength !== olen) {
              zeroOut(outPtr, outLen)
              return ERR_REFUSED
            }
            writeOut(outPtr, plain)
            return OK
          } catch {
            zeroOut(outPtr, outLen)
            return ERR_REFUSED
          } finally {
            keyBytes.fill(0)
          }
        }),
      },
    },

    attach(instance) {
      if (!instance?.exports?.memory) {
        throw new Error('bloodCrypto: WASM instance does not export linear memory (build with --export-memory)')
      }
      memory = instance.exports.memory
    },

    capabilities: {
      random: hasRandom,
      subtle: hasSubtle,
      ed25519: hasEd25519,
      x25519: hasX25519,
    },
  }
}
