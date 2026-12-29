/* Runtime loader for blood-crypto backends in priority order:
 *   1. libsodium
 *   2. rustls (rustls-ffi)
 *   3. BoringSSL
 *   4. OpenSSL 3 / 4 (and OpenSSL 3.5+ for QUIC)
 *
 * Libraries are opened once per process by fixed versioned names so no build
 * requires vendor headers or link flags.
 */
#ifndef __wasm__
#include "api.h"

#include <string.h>

#ifdef _WIN32
#include <windows.h>
static void *lib_open(const char *name) { return (void *)LoadLibraryA(name); }
static void *lib_sym(void *lib, const char *name) { return (void *)GetProcAddress((HMODULE)lib, name); }
static void lib_close(void *lib) {
  if (lib != NULL) FreeLibrary((HMODULE)lib);
}
#else
#include <dlfcn.h>
#include <pthread.h>
static void *lib_open(const char *name) { return dlopen(name, RTLD_NOW | RTLD_LOCAL); }
static void *lib_sym(void *lib, const char *name) { return dlsym(lib, name); }
static void lib_close(void *lib) {
  if (lib != NULL) dlclose(lib);
}
#endif

#define COUNT(list) (sizeof(list) / sizeof((list)[0]))

/* Platform library search lists. */
#ifdef __APPLE__
static const char *const sodium_names[] = {
    "/opt/homebrew/lib/libsodium.26.dylib",
    "/opt/homebrew/lib/libsodium.23.dylib",
    "/opt/homebrew/lib/libsodium.dylib",
    "/usr/local/lib/libsodium.26.dylib",
    "/usr/local/lib/libsodium.23.dylib",
    "/usr/local/lib/libsodium.dylib",
    "/opt/local/lib/libsodium.dylib",
};
static const char *const rustls_names[] = {
    "/opt/homebrew/lib/librustls.dylib",
    "/usr/local/lib/librustls.dylib",
};
static const char *const boring_crypto_names[] = {
    "/opt/homebrew/lib/libboringcrypto.dylib",
    "/usr/local/lib/libboringcrypto.dylib",
};
static const char *const boring_ssl_names[] = {
    "/opt/homebrew/lib/libboringssl.dylib",
    "/usr/local/lib/libboringssl.dylib",
};
static const char *const openssl_crypto_names[] = {
    "/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib",
    "/usr/local/opt/openssl@3/lib/libcrypto.3.dylib",
    "/opt/local/libexec/openssl3/lib/libcrypto.3.dylib",
    "/opt/homebrew/opt/openssl@4/lib/libcrypto.4.dylib",
    "/usr/local/opt/openssl@4/lib/libcrypto.4.dylib",
};
static const char *const openssl_ssl_names[] = {
    "/opt/homebrew/opt/openssl@3/lib/libssl.3.dylib",
    "/usr/local/opt/openssl@3/lib/libssl.3.dylib",
    "/opt/local/libexec/openssl3/lib/libssl.3.dylib",
    "/opt/homebrew/opt/openssl@4/lib/libssl.4.dylib",
    "/usr/local/opt/openssl@4/lib/libssl.4.dylib",
};
#elif defined(_WIN32)
static const char *const sodium_names[] = {"libsodium.dll", "libsodium-26.dll", "libsodium-23.dll"};
static const char *const rustls_names[] = {"rustls.dll", "librustls.dll"};
static const char *const boring_crypto_names[] = {"boringcrypto.dll", "libboringcrypto.dll"};
static const char *const boring_ssl_names[] = {"boringssl.dll", "libboringssl.dll"};
static const char *const openssl_crypto_names[] = {"libcrypto-3-x64.dll", "libcrypto-4-x64.dll"};
static const char *const openssl_ssl_names[] = {"libssl-3-x64.dll", "libssl-4-x64.dll"};
#else
static const char *const sodium_names[] = {"libsodium.so.26", "libsodium.so.23", "libsodium.so"};
static const char *const rustls_names[] = {"librustls.so", "librustls.so.0"};
static const char *const boring_crypto_names[] = {
    "libboringcrypto.so",
    "/usr/lib/x86_64-linux-gnu/android/libcrypto.so.0",
    "/usr/lib/aarch64-linux-gnu/android/libcrypto.so.0",
};
static const char *const boring_ssl_names[] = {
    "libboringssl.so",
    "/usr/lib/x86_64-linux-gnu/android/libssl.so.0",
    "/usr/lib/aarch64-linux-gnu/android/libssl.so.0",
};
static const char *const openssl_crypto_names[] = {"libcrypto.so.3", "libcrypto.so.4"};
static const char *const openssl_ssl_names[] = {"libssl.so.3", "libssl.so.4"};
#endif

static struct bc_sodium_api sodium_api;
static int sodium_ready;

static struct bc_rustls_api rustls_api;
static int rustls_ready;

static struct bc_evp_api boringssl_api;
static int boringssl_ready;

static struct bc_evp_api openssl_api;
static int openssl_ready;

#ifdef _WIN32
static INIT_ONCE init_once = INIT_ONCE_STATIC_INIT;
#else
static pthread_once_t init_once = PTHREAD_ONCE_INIT;
#endif

static void *open_first(const char *const *names, size_t count) {
  for (size_t i = 0; i < count; i++) {
    void *lib = lib_open(names[i]);
    if (lib != NULL) return lib;
  }
  return NULL;
}

static int resolve(void *lib, const char *name, void *slot) {
  void *addr = lib_sym(lib, name);
  if (addr == NULL) return 0;
  memcpy(slot, &addr, sizeof addr);
  return 1;
}

static void load_sodium(void) {
  void *lib = open_first(sodium_names, COUNT(sodium_names));
  if (lib == NULL) return;

#define REQ(name) \
  if (!resolve(lib, #name, &sodium_api.name)) return;
  REQ(sodium_init)
  REQ(randombytes_buf)
  REQ(sodium_memzero)
  REQ(sodium_memcmp)
  REQ(crypto_hash_sha256)
  REQ(crypto_hash_sha256_statebytes)
  REQ(crypto_hash_sha256_init)
  REQ(crypto_hash_sha256_update)
  REQ(crypto_hash_sha256_final)
  REQ(crypto_hash_sha512)
  REQ(crypto_auth_hmacsha256_statebytes)
  REQ(crypto_auth_hmacsha256_init)
  REQ(crypto_auth_hmacsha256_update)
  REQ(crypto_auth_hmacsha256_final)
  REQ(crypto_pwhash_scryptsalsa208sha256_ll)
  REQ(crypto_sign_ed25519_seed_keypair)
  REQ(crypto_sign_ed25519_detached)
  REQ(crypto_sign_ed25519_verify_detached)
  REQ(crypto_sign_ed25519_pk_to_curve25519)
  REQ(crypto_scalarmult_curve25519_base)
  REQ(crypto_scalarmult_curve25519)
  REQ(crypto_aead_chacha20poly1305_ietf_encrypt)
  REQ(crypto_aead_chacha20poly1305_ietf_decrypt)
  REQ(crypto_core_hchacha20)
#undef REQ

  if (sodium_api.sodium_init() < 0) return;

  sodium_api.has_xchacha =
      resolve(lib, "crypto_aead_xchacha20poly1305_ietf_encrypt", &sodium_api.crypto_aead_xchacha20poly1305_ietf_encrypt) &&
      resolve(lib, "crypto_aead_xchacha20poly1305_ietf_decrypt", &sodium_api.crypto_aead_xchacha20poly1305_ietf_decrypt);

  sodium_api.has_aes256gcm =
      resolve(lib, "crypto_aead_aes256gcm_is_available", &sodium_api.crypto_aead_aes256gcm_is_available) &&
      resolve(lib, "crypto_aead_aes256gcm_encrypt", &sodium_api.crypto_aead_aes256gcm_encrypt) &&
      resolve(lib, "crypto_aead_aes256gcm_decrypt", &sodium_api.crypto_aead_aes256gcm_decrypt) &&
      sodium_api.crypto_aead_aes256gcm_is_available() != 0;

  sodium_api.has_ristretto =
      resolve(lib, "crypto_core_ristretto255_scalar_random", &sodium_api.crypto_core_ristretto255_scalar_random) &&
      resolve(lib, "crypto_core_ristretto255_scalar_add", &sodium_api.crypto_core_ristretto255_scalar_add) &&
      resolve(lib, "crypto_core_ristretto255_scalar_sub", &sodium_api.crypto_core_ristretto255_scalar_sub) &&
      resolve(lib, "crypto_core_ristretto255_scalar_mul", &sodium_api.crypto_core_ristretto255_scalar_mul) &&
      resolve(lib, "crypto_core_ristretto255_scalar_invert", &sodium_api.crypto_core_ristretto255_scalar_invert);

  sodium_ready = 1;
}

static void load_rustls(void) {
  void *lib = open_first(rustls_names, COUNT(rustls_names));
  if (lib == NULL) return;

#define REQ(name) \
  if (!resolve(lib, #name, &rustls_api.name)) return;
  REQ(rustls_root_cert_store_builder_new)
  REQ(rustls_root_cert_store_builder_add_pem)
  REQ(rustls_root_cert_store_builder_build)
  REQ(rustls_root_cert_store_builder_free)
  REQ(rustls_root_cert_store_free)
  REQ(rustls_web_pki_server_cert_verifier_builder_new)
  REQ(rustls_web_pki_server_cert_verifier_builder_build)
  REQ(rustls_web_pki_server_cert_verifier_builder_free)
  REQ(rustls_server_cert_verifier_free)
  REQ(rustls_client_config_builder_new_custom)
  REQ(rustls_client_config_builder_set_server_verifier)
  REQ(rustls_client_config_builder_build)
  REQ(rustls_client_config_builder_free)
  REQ(rustls_client_config_free)
  REQ(rustls_certified_key_build)
  REQ(rustls_certified_key_free)
  REQ(rustls_server_config_builder_new_custom)
  REQ(rustls_server_config_builder_set_certified_keys)
  REQ(rustls_server_config_builder_build)
  REQ(rustls_server_config_builder_free)
  REQ(rustls_server_config_free)
  REQ(rustls_client_connection_new)
  REQ(rustls_server_connection_new)
  REQ(rustls_connection_free)
  REQ(rustls_connection_read_tls)
  REQ(rustls_connection_write_tls)
  REQ(rustls_connection_process_new_packets)
  REQ(rustls_connection_wants_read)
  REQ(rustls_connection_wants_write)
  REQ(rustls_connection_is_handshaking)
  REQ(rustls_connection_get_protocol_version)
  REQ(rustls_connection_read)
  REQ(rustls_connection_write)
  REQ(rustls_connection_send_close_notify)
#undef REQ

  rustls_ready = 1;
}

static void load_boringssl(void) {
  void *crypto = open_first(boring_crypto_names, COUNT(boring_crypto_names));
  if (crypto == NULL) return;
  if (lib_sym(crypto, "BORINGSSL_self_test") == NULL && lib_sym(crypto, "EVP_aead_chacha20_poly1305") == NULL) {
    lib_close(crypto);
    return;
  }

  boringssl_api.is_boringssl = 1;

#define FROM_CRYPTO(result, name, params) \
  if (!resolve(crypto, #name, &boringssl_api.name)) return;
  BC_COMMON_CRYPTO_FUNCTIONS(FROM_CRYPTO)
  BC_BORINGSSL_EXTRA_FUNCTIONS(FROM_CRYPTO)
#undef FROM_CRYPTO

  (void)resolve(crypto, "CRYPTO_hchacha20", &boringssl_api.CRYPTO_hchacha20);
  boringssl_ready = 1;

  void *ssl = open_first(boring_ssl_names, COUNT(boring_ssl_names));
  if (ssl == NULL) return;

#define FROM_SSL(result, name, params) \
  if (!resolve(ssl, #name, &boringssl_api.name)) return;
  BC_COMMON_SSL_FUNCTIONS(FROM_SSL)
  BC_BORINGSSL_SSL_FUNCTIONS(FROM_SSL)
#undef FROM_SSL
  boringssl_api.has_ssl = 1;
}

static int load_dtls(void *ssl) {
#define FROM_SSL(result, name, params) \
  if (!resolve(ssl, #name, &openssl_api.name)) return 0;
  BC_DTLS_SSL_FUNCTIONS(FROM_SSL)
#undef FROM_SSL
  return 1;
}

static void load_openssl(void) {
  void *crypto = open_first(openssl_crypto_names, COUNT(openssl_crypto_names));
  if (crypto == NULL) return;

#define FROM_CRYPTO(result, name, params) \
  if (!resolve(crypto, #name, &openssl_api.name)) return;
  BC_COMMON_CRYPTO_FUNCTIONS(FROM_CRYPTO)
  BC_OPENSSL_EXTRA_FUNCTIONS(FROM_CRYPTO)
#undef FROM_CRYPTO

  unsigned int major = openssl_api.OPENSSL_version_major();
  if (major != 3 && major != 4) return;
  openssl_ready = 1;

  void *ssl = open_first(openssl_ssl_names, COUNT(openssl_ssl_names));
  if (ssl == NULL) return;

#define FROM_SSL(result, name, params) \
  if (!resolve(ssl, #name, &openssl_api.name)) return;
  BC_COMMON_SSL_FUNCTIONS(FROM_SSL)
  BC_OPENSSL_SSL_FUNCTIONS(FROM_SSL)
#undef FROM_SSL
  openssl_api.has_ssl = 1;
  openssl_api.has_dtls = load_dtls(ssl);

#define QUIC_CRYPTO(result, name, params) \
  if (!resolve(crypto, #name, &openssl_api.name)) return;
#define QUIC_SSL(result, name, params) \
  if (!resolve(ssl, #name, &openssl_api.name)) return;
  BC_QUIC_CRYPTO_FUNCTIONS(QUIC_CRYPTO)
  BC_QUIC_SSL_FUNCTIONS(QUIC_SSL)
#undef QUIC_CRYPTO
#undef QUIC_SSL
  openssl_api.quic_ext_oid = openssl_api.OBJ_txt2obj("1.3.6.1.4.1.53594.1.1", 1);
  openssl_api.has_quic = openssl_api.quic_ext_oid != NULL;
}

static void load_all(void) {
  load_sodium();
  load_rustls();
  load_boringssl();
  load_openssl();
}

#ifdef _WIN32
static BOOL CALLBACK init_win32(PINIT_ONCE once, PVOID param, PVOID *ctx) {
  (void)once, (void)param, (void)ctx;
  load_all();
  return TRUE;
}
static void ensure_loaded(void) { InitOnceExecuteOnce(&init_once, init_win32, NULL, NULL); }
#else
static void ensure_loaded(void) { (void)pthread_once(&init_once, load_all); }
#endif

const struct bc_sodium_api *bc_sodium(void) {
  ensure_loaded();
  return sodium_ready ? &sodium_api : NULL;
}

const struct bc_rustls_api *bc_rustls(void) {
  ensure_loaded();
  return rustls_ready ? &rustls_api : NULL;
}

const struct bc_evp_api *bc_boringssl(void) {
  ensure_loaded();
  return boringssl_ready ? &boringssl_api : NULL;
}

const struct bc_evp_api *bc_openssl(void) {
  ensure_loaded();
  return openssl_ready ? &openssl_api : NULL;
}

const struct bc_evp_api *bc_openssl_dtls(void) {
  const struct bc_evp_api *o = bc_openssl();
  return o != NULL && o->has_dtls ? o : NULL;
}

const struct bc_evp_api *bc_openssl_quic(void) {
  const struct bc_evp_api *o = bc_openssl();
  return o != NULL && o->has_quic ? o : NULL;
}

const struct bc_evp_api *bc_evp_any(void) {
  const struct bc_evp_api *b = bc_boringssl();
  return b != NULL ? b : bc_openssl();
}

const struct bc_evp_api *bc_evp_ssl_any(void) {
  const struct bc_evp_api *b = bc_boringssl();
  if (b != NULL && b->has_ssl) return b;
  const struct bc_evp_api *o = bc_openssl();
  return o != NULL && o->has_ssl ? o : NULL;
}

static void *(*const volatile bc_volatile_memset)(void *, int, size_t) = memset;

void bc_volatile_zero(uint8_t *data, size_t len) {
  if (len == 0 || data == NULL) return;
  bc_volatile_memset(data, 0, len);
}

/* bc_available_backends returns a bitmask of loaded backends. */
uint32_t bc_available_backends(void) {
  ensure_loaded();
  uint32_t mask = 0;
  if (sodium_ready) mask |= BC_HAS_LIBSODIUM;
  if (rustls_ready) mask |= BC_HAS_RUSTLS;
  if (boringssl_ready) mask |= BC_HAS_BORINGSSL;
  if (openssl_ready) mask |= BC_HAS_OPENSSL;
  if (openssl_ready && openssl_api.has_quic) mask |= BC_HAS_OPENSSL_QUIC;
  return mask;
}

/* bc_backend_for reports which backend handles the requested capability. */
uint32_t bc_backend_for(uint32_t cap) {
  const struct bc_sodium_api *s = bc_sodium();
  const struct bc_rustls_api *r = bc_rustls();
  const struct bc_evp_api *b = bc_boringssl();
  const struct bc_evp_api *o = bc_openssl();

  switch (cap) {
    case BC_CAP_RANDOM:
    case BC_CAP_SHA256:
    case BC_CAP_SHA512:
    case BC_CAP_HMAC_SHA256:
    case BC_CAP_HKDF_SHA256:
    case BC_CAP_SCRYPT:
    case BC_CAP_ED25519:
    case BC_CAP_X25519:
    case BC_CAP_CHACHA20_POLY1305:
    case BC_CAP_XCHACHA20_POLY1305:
      if (s != NULL) return BC_BACKEND_LIBSODIUM;
      if (b != NULL) return BC_BACKEND_BORINGSSL;
      if (o != NULL) return BC_BACKEND_OPENSSL;
      return BC_BACKEND_NONE;

    case BC_CAP_AES256_GCM:
      if (s != NULL && s->has_aes256gcm) return BC_BACKEND_LIBSODIUM;
      if (b != NULL) return BC_BACKEND_BORINGSSL;
      if (o != NULL) return BC_BACKEND_OPENSSL;
      return BC_BACKEND_NONE;

    case BC_CAP_SHAMIR:
      if (s != NULL && s->has_ristretto) return BC_BACKEND_LIBSODIUM;
      if (b != NULL) return BC_BACKEND_BORINGSSL;
      if (o != NULL) return BC_BACKEND_OPENSSL;
      return BC_BACKEND_NONE;

    case BC_CAP_SHA1:
    case BC_CAP_HMAC_SHA1:
    case BC_CAP_AES128_CTR:
    case BC_CAP_AES128_GCM:
    case BC_CAP_AES256_BLOCK:
      if (b != NULL) return BC_BACKEND_BORINGSSL;
      if (o != NULL) return BC_BACKEND_OPENSSL;
      return BC_BACKEND_NONE;

    case BC_CAP_TLS:
      if (r != NULL) return BC_BACKEND_RUSTLS;
      if (b != NULL && b->has_ssl) return BC_BACKEND_BORINGSSL;
      if (o != NULL && o->has_ssl) return BC_BACKEND_OPENSSL;
      return BC_BACKEND_NONE;

    case BC_CAP_DTLS:
      if (o != NULL && o->has_dtls) return BC_BACKEND_OPENSSL;
      return BC_BACKEND_NONE;

    case BC_CAP_QUIC:
      if (o != NULL && o->has_quic) return BC_BACKEND_OPENSSL;
      return BC_BACKEND_NONE;

    default:
      return BC_BACKEND_NONE;
  }
}
#else
typedef int bc_native_load_unused;
#endif
