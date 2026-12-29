<div align="center">
  <h1>blood-crypto</h1>

  <h3>Cryptography FFI bindings for Blood</h3>

  <p>
    Runtime-loaded bindings to libsodium, rustls, BoringSSL, OpenSSL, and browser Web Crypto (WASM/JSPI) with automatic priority selection and zero build-time headers.
  </p>
</div>

--------

**blood-crypto** provides cryptographic primitives, TLS 1.3, DTLS 1.2,
and QUIC for [Blood] packages. Because Blood's native standard library
cryptography is not yet audited, `blood-crypto` delegates every cryptographic
operation to established audited C/Rust implementations loaded dynamically at run time.

Backends are probed once per process and dispatched per capability in strict
priority order:

1. **libsodium** — CSPRNG, cleansing, constant-time compare, SHA-256 (one-shot
   and streaming), SHA-512, HMAC-SHA256, HKDF-SHA256, scrypt, Ed25519,
   Ed25519-to-X25519, X25519, ChaCha20-Poly1305, HChaCha20,
   XChaCha20-Poly1305, AES-256-GCM (when hardware-accelerated), and
   constant-time Ristretto255 scalar / Shamir secret sharing
2. **rustls** (`rustls-ffi`) — memory-buffered TLS 1.3
3. **BoringSSL** — fallback for all primitives, SHA-1, HMAC-SHA1, AES-128-CTR,
   AES-128-GCM, AES-256-ECB, X.509 certificate generation, and TLS 1.3
4. **OpenSSL 3 / 4** — fallback for all primitives, TLS 1.3, memory-buffered
   DTLS 1.2 with ECDSA P-256 certificates, and OpenSSL 3.5+ memory-buffered QUIC
   over mutual TLS 1.3
5. **Web Crypto API (`wasm32-unknown-unknown`)** — browser and Node WebAssembly
   backend via JSPI (`crypto.getRandomValues` and `crypto.subtle` for digests,
   HMAC, HKDF, Ed25519, X25519, and AES-256-GCM) alongside in-WASM BLAKE3 1.8.9

Official **BLAKE3 1.8.9** C reference sources (CC0) are vendored directly for
BLAKE3 hashing and `blake3_derive_key`. Portable ISO C11 implementations of
**FIPS 202 (SHA3-256, SHAKE256)**, **FIPS 203 (ML-KEM-768)**, and **FIPS 204
(ML-DSA-65)** run identically on native targets and `wasm32-unknown-unknown`,
and compose with the active X25519 backend to provide **X-Wing** hybrid KEM
(`draft-connolly-cfrg-xwing-kem`).

[Blood]: https://github.com/aperturerobotics/blood

Features:

- **Strict Priority Dispatch**: Uses `libsodium` -> `rustls` -> `BoringSSL` ->
  `OpenSSL` automatically per capability depending on what is installed
- **Zero Build-Time Dependencies**: Loads shared libraries dynamically via
  `dlopen` / `LoadLibraryA` without vendor headers or link flags
- **Memory-Buffered TLS 1.3, DTLS 1.2 & QUIC**: No socket I/O inside the FFI layer;
  callers feed and drain encrypted bytes or datagrams cleanly
- **SRTP and STUN Primitives**: AES-128-CM (RFC 3711), AEAD-AES-128-GCM and
  AEAD-AES-256-GCM (RFC 7714), and HMAC-SHA1, tested against the RFC vectors
- **Streaming SHA-256 with Snapshots**: Supports both consuming `finish()` and
  non-destructive `snapshot()` across all crypto backends
- **Browser / WASM Support**: Compiles cleanly to `wasm32-unknown-unknown`
  with in-WASM BLAKE3 1.8.9 and a zero-dependency Web Crypto JSPI host bridge
  (`wasm/webcrypto.mjs`)
- **Fail-Closed Verification**: Rejects low-order X25519 keys, unreduced
  Ristretto255 scalars, and bad AEAD tags while zeroing output buffers on error

## Getting Started

Add `blood_crypto` as a dependency in your `package.blood`:

```blood
Package {
    name: "my_app"
    deps: [
        Dep {
            name: "blood_crypto",
            source: .Git { url: "https://github.com/s4wave/blood-crypto", rev: "<commit>" },
            allow_ffi: true,
        }
    ]
    caps: []
}
```

Provide `blood_crypto.Native` once at your program entrypoint:

```blood
pub fn main() -> i32 {
    provide { blood_crypto.Native } {
        let digest = blood_crypto.sha256(std.bytes.of_str("hello")) catch { _ => return 1 }
        0
    }
}
```

### DTLS-SRTP

A `DtlsConfig` holds one certificate and the SRTP profiles you offer. Move the
datagrams yourself with `feed` and `drain`, and call `tick` when `timeout`
expires so that lost flights are sent again:

```blood
let cert = blood_crypto.ecdsa_self_signed(30)?
let config = blood_crypto.DtlsConfig.new(cert.certificate_pem, cert.key_pem, [.AeadAes128Gcm, .Aes128CmHmacSha1_80])?
defer blood_crypto.DtlsConfig.free(move config)
let conn = config.connect(1200)?
defer blood_crypto.DtlsConnection.free(move conn)

// Repeat with each datagram from the peer until handshake returns Ready.
let step = conn.handshake()?
loop {
    let .Some(datagram) = conn.drain()? else { break }
    send(datagram)
}

// The handshake accepts any certificate, so check the signaled fingerprint first.
if conn.peer_fingerprint()? != expected { fail .Refused }
let .Some(profile) = conn.srtp_profile() else { fail .Refused }
let length = 2 * (profile.key_length() + profile.salt_length())
let keys = conn.export_keying_material(blood_crypto.SRTP_EXPORT_LABEL, length)?
```

## Running from source

To check, lint, and run the RFC test suite:

```bash
# Typecheck
blood check

# Lint
blood lint

# Run RFC test vectors
blood test
```

At run time, install at least one supported native backend:

- **macOS (Homebrew)**: `brew install libsodium openssl@3`
- **Debian / Ubuntu**: `apt-get install libsodium23 libssl3`

## Browser / WebAssembly (`wasm32-unknown-unknown`)

On `wasm32-unknown-unknown`, `blood-crypto` compiles with zero POSIX or OS
headers:

- **In-WASM (zero JS calls)**: vendored BLAKE3 1.8.9 (`blake3`,
  `blake3_derive_key`), FIPS 202 (`sha3_256`, `shake256`), FIPS 203
  (`mlkem768_*`), FIPS 204 (`mldsa65_*`), `cleanse`, and `constant_time_eq`.
  `xwing_*` combines in-WASM ML-KEM-768 and SHA3/SHAKE256 with WebCrypto X25519.
- **Web Crypto API via JSPI (`wasm/webcrypto.mjs`)**: `available_backends`
  (`Backend.WebCrypto`), `random_bytes` (sync `crypto.getRandomValues`, chunked
  at 65,536 bytes), `sha256` (one-shot, streaming `Sha256`, and value-typed
  `Sha256State`), `sha512`, `sha1`, `hmac_sha256`, `hkdf_sha256`, `ed25519`
  (when supported by the host, probed at init), `x25519` (when supported, with
  low-order all-zero rejection), and `Aead.Aes256Gcm` (128-bit tag).
- **Native-only (`CryptoError.Unavailable` / `Backend.None` on WASM)**:
  `scrypt`, `ChaCha20Poly1305`, `XChaCha20Poly1305`, `hchacha20`,
  `aes256_block_*`, `ed25519_to_x25519`, Ristretto255 scalars / Shamir secret
  sharing, TLS 1.3, and QUIC.

Pair `bloodCrypto()` with `bloodTasks()` from Blood's `std/rt/stask/host.mjs`:

```js
import { bloodCrypto } from './wasm/webcrypto.mjs'
import { bloodTasks } from './host.mjs'

const tasks = bloodTasks()
const crypto = await bloodCrypto()
const { instance } = await WebAssembly.instantiate(bytes, {
  ...tasks.imports,
  ...crypto.imports,
})
crypto.attach(instance)
tasks.attach(instance)
await tasks.call('my_export')
```

`bloodCrypto()` wraps async `crypto.subtle.*` imports with
`WebAssembly.Suspending`, copies inputs before every `await`, and re-reads
`memory.buffer` after every `await` so linear memory growth is safe.

To build and verify the end-to-end WASM test suite without keeping a root
`workspace.blood` (so `blood-crypto` remains a single-package library repo):

```bash
printf 'Workspace {\n    members: [".", "wasm/smoke"]\n}\n' > workspace.blood
blood build blood_crypto_wasm_smoke.smoke_run --target wasm32-unknown-unknown --emit cdylib -o wasm/smoke/smoke.wasm
rm workspace.blood
node wasm/webcrypto_test.mjs wasm/smoke/smoke.wasm
```

On Node versions before 23, pass `--experimental-wasm-jspi` to `node`.

## Architecture

Every FFI symbol lives under `native/` and is compiled directly by Blood's C
toolchain with `-std=c11 -O2 -Wall -Wextra`:

- `native/load.c` — one-time thread-safe backend discovery (`bc_available_backends`, `bc_backend_for`)
- `native/crypto.c` — random bytes, cleansing, constant-time compare, digests, HMAC, HKDF, scrypt, Ed25519, X25519, AEAD, HChaCha20, AES-128-CTR, AES-256 block
- `native/field.c` — Ristretto255 scalar field arithmetic, Shamir secret sharing, and BIGNUM Ed25519-to-X25519 fallback
- `native/tls.c` — memory-buffered TLS 1.3 (`rustls` -> `BoringSSL` -> `OpenSSL`) and Ed25519 and ECDSA P-256 self-signed X.509 generation
- `native/dtls.c` — memory-buffered DTLS 1.2 with `use_srtp` and keying material export (`OpenSSL 3 / 4`)
- `native/quic.c` — memory-buffered mutual TLS 1.3 QUIC (`OpenSSL 3.5+`)
- `wasm/webcrypto.c` — `wasm32` C shim with in-WASM BLAKE3/cleanse/constant-time compare and `"blood_crypto"` host imports
- `wasm/webcrypto.mjs` — zero-dependency ES module bridging `"blood_crypto"` imports to Web Crypto via JSPI
- `wasm/include/` — freestanding `<assert.h>` and `<string.h>` shims for `wasm32-unknown-unknown`
- `blake3/` — unchanged upstream BLAKE3 1.8.9 C sources

The Blood layer isolates all `extern service` calls in `native.blood` and
exposes typed modules (`digest.blood`, `keys.blood`, `aead.blood`,
`field.blood`, `tls/`, `dtls/`, `quic/`).

## License

`blood-crypto` is licensed under the permissive MIT license. See
[LICENSE](./LICENSE).

The vendored BLAKE3 reference files under `blake3/` are dual-licensed under
CC0-1.0 / Apache-2.0 (see [blake3/LICENSE_CC0](./blake3/LICENSE_CC0)).

## Support and Community

`blood-crypto` is part of the [Spacewave] ecosystem.

We welcome contributions in the form of GitHub issues and pull requests.

Please open a [GitHub issue] with any questions / issues / suggestions.

[Spacewave]: https://spacewave.app
[GitHub issue]: https://github.com/s4wave/blood-crypto/issues/new

... or feel free to reach out via [Email] or [Discord]!

[Email]: mailto:oss@spacewave.app
[Discord]: https://discord.gg/KJutMESRsT
