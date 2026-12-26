<div align="center">
  <h1>blood-crypto</h1>

  <h3>Audited cryptography FFI bindings for Blood</h3>

  <p>
    Runtime-loaded bindings to libsodium, rustls, BoringSSL, and OpenSSL with automatic priority selection and zero build-time headers.
  </p>
</div>

--------

**blood-crypto** provides audited cryptographic primitives, TLS 1.3, and QUIC
for [Blood] packages. Because Blood's native standard library cryptography is
not yet audited, `blood-crypto` delegates every cryptographic operation to
established C/Rust implementations loaded dynamically at run time.

Backends are probed once per process and dispatched per capability in strict
priority order:

1. **libsodium** — CSPRNG, cleansing, constant-time compare, SHA-256 (one-shot
   and streaming), SHA-512, HMAC-SHA256, HKDF-SHA256, scrypt, Ed25519,
   Ed25519-to-X25519, X25519, ChaCha20-Poly1305, HChaCha20,
   XChaCha20-Poly1305, AES-256-GCM (when hardware-accelerated), and
   constant-time Ristretto255 scalar / Shamir secret sharing
2. **rustls** (`rustls-ffi`) — memory-buffered TLS 1.3
3. **BoringSSL** — fallback for all primitives, SHA-1, AES-256-ECB, X.509
   certificate generation, and TLS 1.3
4. **OpenSSL 3 / 4** — fallback for all primitives, TLS 1.3, and OpenSSL 3.5+
   memory-buffered QUIC over mutual TLS 1.3

Official **BLAKE3 1.8.9** C reference sources (CC0) are vendored directly for
BLAKE3 hashing and `blake3_derive_key`.

[Blood]: https://github.com/aperturerobotics/blood

Features:

- **Strict Priority Dispatch**: Uses `libsodium` -> `rustls` -> `BoringSSL` ->
  `OpenSSL` automatically per capability depending on what is installed
- **Zero Build-Time Dependencies**: Loads shared libraries dynamically via
  `dlopen` / `LoadLibraryA` without vendor headers or link flags
- **Memory-Buffered TLS 1.3 & QUIC**: No socket I/O inside the FFI layer;
  callers feed and drain encrypted bytes or datagrams cleanly
- **Streaming SHA-256 with Snapshots**: Supports both consuming `finish()` and
  non-destructive `snapshot()` across all crypto backends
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

## Architecture

Every FFI symbol lives under `native/` and is compiled directly by Blood's C
toolchain with `-std=c11 -O2 -Wall -Wextra`:

- `native/load.c` — one-time thread-safe backend discovery (`bc_available_backends`, `bc_backend_for`)
- `native/crypto.c` — random bytes, cleansing, constant-time compare, digests, HMAC, HKDF, scrypt, Ed25519, X25519, AEAD, HChaCha20, AES-256 block
- `native/field.c` — Ristretto255 scalar field arithmetic, Shamir secret sharing, and BIGNUM Ed25519-to-X25519 fallback
- `native/tls.c` — memory-buffered TLS 1.3 (`rustls` -> `BoringSSL` -> `OpenSSL`) and Ed25519 self-signed X.509 generation
- `native/quic.c` — memory-buffered mutual TLS 1.3 QUIC (`OpenSSL 3.5+`)
- `blake3/` — unchanged upstream BLAKE3 1.8.9 C sources

The Blood layer isolates all `extern service` calls in `native.blood` and
exposes typed modules (`digest.blood`, `keys.blood`, `aead.blood`,
`field.blood`, `tls.blood`, `quic.blood`).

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
