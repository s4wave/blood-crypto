/* Priority-dispatched cryptographic primitives:
 *   libsodium -> BoringSSL -> OpenSSL 3/4 (+ vendored BLAKE3 1.8.9).
 */
#ifndef __wasm__
#include "api.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

#include "../blake3/blake3.h"

enum { KEY_SIZE = 32, SIGNATURE_SIZE = 64, NONCE_SIZE = 12, XNONCE_SIZE = 24, TAG_SIZE = 16, SHA256_SIZE = 32 };
enum { AES128_KEY_SIZE = 16, AES_BLOCK_SIZE = 16, SHA1_SIZE = 20 };

/* Constants from openssl/evp.h and openssl/obj_mac.h (matching BoringSSL and OpenSSL 3). */
enum {
  PKEY_X25519 = 1034,
  PKEY_HKDF = 1036,
  PKEY_ED25519 = 1087,
  CTRL_SET_IVLEN = 0x9,
  CTRL_GET_TAG = 0x10,
  CTRL_SET_TAG = 0x11
};

#define SCRYPT_SLACK ((uint64_t)1 << 20)

/* -------------------------------------------------------------------------
 * Randomness, memory hygiene, constant-time compare
 * ------------------------------------------------------------------------- */
int bc_random(uint8_t *out, size_t out_len) {
  if (out_len == 0) return BC_OK;
  if (out == NULL) return BC_ERR_INVALID;
  const struct bc_sodium_api *s = bc_sodium();
  if (s != NULL) {
    s->randombytes_buf(out, out_len);
    return BC_OK;
  }
  const struct bc_evp_api *e = bc_evp_any();
  if (e == NULL) return BC_ERR_UNAVAILABLE;
  if (out_len > INT_MAX) return BC_ERR_INVALID;
  int ok = (!e->is_boringssl && e->RAND_priv_bytes != NULL) ? e->RAND_priv_bytes(out, (int)out_len)
                                                            : e->RAND_bytes(out, (int)out_len);
  if (ok != 1) {
    bc_volatile_zero(out, out_len);
    return BC_ERR_FAILED;
  }
  return BC_OK;
}

int bc_cleanse(uint8_t *data, size_t len) {
  if (len == 0) return BC_OK;
  if (data == NULL) return BC_ERR_INVALID;
  const struct bc_sodium_api *s = bc_sodium();
  if (s != NULL) {
    s->sodium_memzero(data, len);
    return BC_OK;
  }
  const struct bc_evp_api *e = bc_evp_any();
  if (e != NULL) {
    e->OPENSSL_cleanse(data, len);
    return BC_OK;
  }
  bc_volatile_zero(data, len);
  return BC_OK;
}

/* bc_constant_time_eq returns 1 when equal, 0 when unequal. */
int bc_constant_time_eq(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len) {
  if (a_len != b_len) return 0;
  if (a_len == 0) return 1;
  if (a == NULL || b == NULL) return 0;
  const struct bc_sodium_api *s = bc_sodium();
  if (s != NULL) return s->sodium_memcmp(a, b, a_len) == 0 ? 1 : 0;
  const struct bc_evp_api *e = bc_evp_any();
  if (e != NULL) return e->CRYPTO_memcmp(a, b, a_len) == 0 ? 1 : 0;
  uint8_t diff = 0;
  for (size_t i = 0; i < a_len; i++) diff |= (uint8_t)(a[i] ^ b[i]);
  return diff == 0 ? 1 : 0;
}

/* -------------------------------------------------------------------------
 * Digests (SHA-256, SHA-1, SHA-512, streaming SHA-256, BLAKE3)
 * ------------------------------------------------------------------------- */
int bc_digest(uint32_t kind, const uint8_t *data, size_t len, uint8_t *out, size_t out_len) {
  if (out == NULL || (len != 0 && data == NULL)) return BC_ERR_INVALID;
  const uint8_t *src = len == 0 ? (const uint8_t *)"" : data;
  const struct bc_sodium_api *s = bc_sodium();

  if (kind == BC_DIGEST_SHA256) {
    if (out_len != 32) return BC_ERR_INVALID;
    if (s != NULL) return s->crypto_hash_sha256(out, src, (unsigned long long)len) == 0 ? BC_OK : BC_ERR_FAILED;
  } else if (kind == BC_DIGEST_SHA512) {
    if (out_len != 64) return BC_ERR_INVALID;
    if (s != NULL) return s->crypto_hash_sha512(out, src, (unsigned long long)len) == 0 ? BC_OK : BC_ERR_FAILED;
  } else if (kind == BC_DIGEST_SHA1) {
    if (out_len != 20) return BC_ERR_INVALID;
  } else {
    return BC_ERR_INVALID;
  }

  const struct bc_evp_api *e = bc_evp_any();
  if (e == NULL) return BC_ERR_UNAVAILABLE;
  if (kind == BC_DIGEST_SHA1 && e->SHA1_Init != NULL) {
    uint64_t ctx[16];
    int ok = e->SHA1_Init(ctx) == 1 && (len == 0 || e->SHA1_Update(ctx, src, len) == 1) && e->SHA1_Final(out, ctx) == 1;
    bc_volatile_zero((uint8_t *)ctx, sizeof ctx);
    if (!ok) bc_volatile_zero(out, out_len);
    return ok ? BC_OK : BC_ERR_FAILED;
  }
  const EVP_MD *md = kind == BC_DIGEST_SHA256 ? e->md_sha256 : kind == BC_DIGEST_SHA1 ? e->md_sha1 : e->md_sha512;
  unsigned int written = 0;
  int ok = e->EVP_Digest(src, len, out, &written, md, NULL);
  return ok == 1 && written == out_len ? BC_OK : BC_ERR_FAILED;
}

struct bc_sha256_ctx {
  uint32_t backend;
  const struct bc_evp_api *evp;
  void *inner;
  size_t inner_size;
};

struct bc_sha256_ctx *bc_sha256_new(void) {
  const struct bc_sodium_api *s = bc_sodium();
  if (s != NULL) {
    size_t sz = s->sha256_statebytes;
    struct bc_sha256_ctx *ctx = calloc(1, sizeof *ctx);
    void *state = calloc(1, sz);
    if (ctx != NULL && state != NULL && s->crypto_hash_sha256_init(state) == 0) {
      ctx->backend = BC_BACKEND_LIBSODIUM;
      ctx->inner = state;
      ctx->inner_size = sz;
      return ctx;
    }
    free(state);
    free(ctx);
    return NULL;
  }

  const struct bc_evp_api *e = bc_evp_any();
  if (e == NULL) return NULL;
  struct bc_sha256_ctx *ctx = calloc(1, sizeof *ctx);
  EVP_MD_CTX *md = e->EVP_MD_CTX_new();
  if (ctx != NULL && md != NULL && e->EVP_DigestInit_ex(md, e->md_sha256, NULL) == 1) {
    ctx->backend = e->is_boringssl ? BC_BACKEND_BORINGSSL : BC_BACKEND_OPENSSL;
    ctx->evp = e;
    ctx->inner = md;
    return ctx;
  }
  if (md != NULL) e->EVP_MD_CTX_free(md);
  free(ctx);
  return NULL;
}

int bc_sha256_update(struct bc_sha256_ctx *ctx, const uint8_t *data, size_t len) {
  if (ctx == NULL || (len != 0 && data == NULL)) return BC_ERR_INVALID;
  if (len == 0) return BC_OK;
  if (ctx->backend == BC_BACKEND_LIBSODIUM) {
    return bc_sodium()->crypto_hash_sha256_update(ctx->inner, data, (unsigned long long)len) == 0 ? BC_OK : BC_ERR_FAILED;
  }
  return ctx->evp->EVP_DigestUpdate((EVP_MD_CTX *)ctx->inner, data, len) == 1 ? BC_OK : BC_ERR_FAILED;
}

struct bc_sha256_ctx *bc_sha256_clone(const struct bc_sha256_ctx *ctx) {
  if (ctx == NULL) return NULL;
  struct bc_sha256_ctx *copy = calloc(1, sizeof *copy);
  if (copy == NULL) return NULL;
  copy->backend = ctx->backend;
  copy->evp = ctx->evp;
  copy->inner_size = ctx->inner_size;

  if (ctx->backend == BC_BACKEND_LIBSODIUM) {
    copy->inner = calloc(1, ctx->inner_size);
    if (copy->inner == NULL) {
      free(copy);
      return NULL;
    }
    memcpy(copy->inner, ctx->inner, ctx->inner_size);
    return copy;
  }

  EVP_MD_CTX *md = ctx->evp->EVP_MD_CTX_new();
  if (md != NULL && ctx->evp->EVP_MD_CTX_copy_ex(md, (const EVP_MD_CTX *)ctx->inner) == 1) {
    copy->inner = md;
    return copy;
  }
  if (md != NULL) ctx->evp->EVP_MD_CTX_free(md);
  free(copy);
  return NULL;
}

int bc_sha256_final(struct bc_sha256_ctx *ctx, uint8_t *out, size_t out_len) {
  if (ctx == NULL || out == NULL || out_len != SHA256_SIZE) return BC_ERR_INVALID;
  if (ctx->backend == BC_BACKEND_LIBSODIUM) {
    return bc_sodium()->crypto_hash_sha256_final(ctx->inner, out) == 0 ? BC_OK : BC_ERR_FAILED;
  }
  unsigned int written = 0;
  return ctx->evp->EVP_DigestFinal_ex((EVP_MD_CTX *)ctx->inner, out, &written) == 1 && written == SHA256_SIZE ? BC_OK
                                                                                                              : BC_ERR_FAILED;
}

void bc_sha256_free(struct bc_sha256_ctx *ctx) {
  if (ctx == NULL) return;
  if (ctx->backend == BC_BACKEND_LIBSODIUM) {
    bc_cleanse((uint8_t *)ctx->inner, ctx->inner_size);
    free(ctx->inner);
  } else if (ctx->inner != NULL) {
    ctx->evp->EVP_MD_CTX_free((EVP_MD_CTX *)ctx->inner);
  }
  free(ctx);
}

/* Value-typed SHA-256 state layout: [8-byte header with backend ID][up to 248 bytes of state]. */
enum { SHA256_STATE_BYTES = 256, SHA256_STATE_HEADER = 8 };

int bc_sha256_state_init(uint8_t *state, size_t state_len) {
  if (state == NULL || state_len != SHA256_STATE_BYTES) return BC_ERR_INVALID;
  memset(state, 0, state_len);

  const struct bc_sodium_api *s = bc_sodium();
  if (s != NULL && s->sha256_statebytes <= SHA256_STATE_BYTES - SHA256_STATE_HEADER) {
    uint64_t buf[31];
    size_t sz = s->sha256_statebytes;
    int ok = s->crypto_hash_sha256_init(buf) == 0;
    if (ok) {
      state[0] = BC_BACKEND_LIBSODIUM;
      memcpy(state + SHA256_STATE_HEADER, buf, sz);
    }
    bc_volatile_zero((uint8_t *)buf, sz);
    return ok ? BC_OK : BC_ERR_FAILED;
  }

  const struct bc_evp_api *e = bc_evp_any();
  if (e == NULL) return BC_ERR_UNAVAILABLE;
  uint64_t buf[16];
  int ok = e->SHA256_Init(buf) == 1;
  if (ok) {
    state[0] = e->is_boringssl ? BC_BACKEND_BORINGSSL : BC_BACKEND_OPENSSL;
    memcpy(state + SHA256_STATE_HEADER, buf, 112);
  }
  bc_volatile_zero((uint8_t *)buf, 112);
  return ok ? BC_OK : BC_ERR_FAILED;
}

int bc_sha256_state_update(uint8_t *state, size_t state_len, const uint8_t *data, size_t len) {
  if (state == NULL || state_len != SHA256_STATE_BYTES || (len != 0 && data == NULL)) return BC_ERR_INVALID;
  if (len == 0) return BC_OK;

  if (state[0] == BC_BACKEND_LIBSODIUM) {
    const struct bc_sodium_api *s = bc_sodium();
    if (s == NULL) return BC_ERR_UNAVAILABLE;
    uint64_t buf[31];
    size_t sz = s->sha256_statebytes;
    memcpy(buf, state + SHA256_STATE_HEADER, sz);
    int ok = s->crypto_hash_sha256_update(buf, data, (unsigned long long)len) == 0;
    if (ok) memcpy(state + SHA256_STATE_HEADER, buf, sz);
    bc_volatile_zero((uint8_t *)buf, sz);
    return ok ? BC_OK : BC_ERR_FAILED;
  }

  const struct bc_evp_api *e = state[0] == BC_BACKEND_BORINGSSL ? bc_boringssl() : bc_openssl();
  if (e == NULL) return BC_ERR_UNAVAILABLE;
  uint64_t buf[16];
  memcpy(buf, state + SHA256_STATE_HEADER, 112);
  int ok = e->SHA256_Update(buf, data, len) == 1;
  if (ok) memcpy(state + SHA256_STATE_HEADER, buf, 112);
  bc_volatile_zero((uint8_t *)buf, 112);
  return ok ? BC_OK : BC_ERR_FAILED;
}

int bc_sha256_state_sum(const uint8_t *state, size_t state_len, uint8_t *out, size_t out_len) {
  if (state == NULL || out == NULL || state_len != SHA256_STATE_BYTES || out_len != SHA256_SIZE) return BC_ERR_INVALID;

  if (state[0] == BC_BACKEND_LIBSODIUM) {
    const struct bc_sodium_api *s = bc_sodium();
    if (s == NULL) return BC_ERR_UNAVAILABLE;
    uint64_t buf[31];
    size_t sz = s->sha256_statebytes;
    memcpy(buf, state + SHA256_STATE_HEADER, sz);
    int ok = s->crypto_hash_sha256_final(buf, out) == 0;
    bc_volatile_zero((uint8_t *)buf, sz);
    return ok ? BC_OK : BC_ERR_FAILED;
  }

  const struct bc_evp_api *e = state[0] == BC_BACKEND_BORINGSSL ? bc_boringssl() : bc_openssl();
  if (e == NULL) return BC_ERR_UNAVAILABLE;
  uint64_t buf[16];
  memcpy(buf, state + SHA256_STATE_HEADER, 112);
  int ok = e->SHA256_Final(out, buf) == 1;
  bc_volatile_zero((uint8_t *)buf, 112);
  return ok ? BC_OK : BC_ERR_FAILED;
}

int bc_blake3(const uint8_t *context, size_t context_len, const uint8_t *data, size_t len, uint8_t *out, size_t out_len) {
  if ((context_len != 0 && context == NULL) || (len != 0 && data == NULL) || (out_len != 0 && out == NULL)) {
    return BC_ERR_INVALID;
  }
  if (context_len == 0 && len <= BLAKE3_BLOCK_LEN && out_len <= 64) {
    bc_blake3_short(data, len, out, out_len);
    return BC_OK;
  }
  blake3_hasher hasher;
  if (context_len == 0) {
    blake3_hasher_init(&hasher);
  } else {
    blake3_hasher_init_derive_key_raw(&hasher, context, context_len);
  }
  if (len != 0) blake3_hasher_update(&hasher, data, len);
  blake3_hasher_finalize(&hasher, out, out_len);
  /* Inputs up to one chunk never write cv_stack, so cleansing up to cv_stack wipes every touched byte. */
  size_t cleanse_len = len <= BLAKE3_CHUNK_LEN ? offsetof(blake3_hasher, cv_stack) : sizeof hasher;
  bc_volatile_zero((uint8_t *)&hasher, cleanse_len);
  return BC_OK;
}

/* -------------------------------------------------------------------------
 * HMAC-SHA256, HMAC-SHA1, HKDF-SHA256 (RFC 5869), scrypt (RFC 7914)
 * ------------------------------------------------------------------------- */
static int sodium_hmac_sha256_with_state(const struct bc_sodium_api *s, void *state, const uint8_t *key, size_t key_len,
                                         const uint8_t *data, size_t len, uint8_t *out) {
  const uint8_t *k = key_len == 0 ? (const uint8_t *)"" : key;
  const uint8_t *d = len == 0 ? (const uint8_t *)"" : data;
  int ok = s->crypto_auth_hmacsha256_init(state, k, key_len) == 0 &&
           (len == 0 || s->crypto_auth_hmacsha256_update(state, d, (unsigned long long)len) == 0) &&
           s->crypto_auth_hmacsha256_final(state, out) == 0;
  return ok ? BC_OK : BC_ERR_FAILED;
}

static int sodium_hmac_sha256(const struct bc_sodium_api *s, const uint8_t *key, size_t key_len, const uint8_t *data,
                              size_t len, uint8_t *out) {
  uint64_t stack_state[64];
  size_t sz = s->hmacsha256_statebytes;
  void *state = sz <= sizeof stack_state ? (void *)stack_state : calloc(1, sz);
  if (state == NULL) return BC_ERR_FAILED;
  int status = sodium_hmac_sha256_with_state(s, state, key, key_len, data, len, out);
  bc_volatile_zero((uint8_t *)state, sz);
  if (state != (void *)stack_state) free(state);
  return status;
}

static int evp_hmac(const struct bc_evp_api *e, const EVP_MD *md, const uint8_t *key, size_t key_len, const uint8_t *data,
                    size_t len, uint8_t *out, size_t out_len) {
  unsigned int written = 0;
  const uint8_t *code = e->HMAC(md, key, (int)key_len, len == 0 ? (const uint8_t *)"" : data, len, out, &written);
  return code != NULL && written == out_len ? BC_OK : BC_ERR_FAILED;
}

int bc_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data, size_t len, uint8_t *out, size_t out_len) {
  if (key == NULL || out == NULL || (len != 0 && data == NULL) || key_len == 0 || key_len > INT_MAX ||
      out_len != SHA256_SIZE)
    return BC_ERR_INVALID;
  const struct bc_sodium_api *s = bc_sodium();
  if (s != NULL) return sodium_hmac_sha256(s, key, key_len, data, len, out);

  const struct bc_evp_api *e = bc_evp_any();
  if (e == NULL) return BC_ERR_UNAVAILABLE;
  return evp_hmac(e, e->md_sha256, key, key_len, data, len, out, out_len);
}

/* libsodium has no HMAC-SHA1, so dispatch starts at BoringSSL. */
int bc_hmac_sha1(const uint8_t *key, size_t key_len, const uint8_t *data, size_t len, uint8_t *out, size_t out_len) {
  if (key == NULL || out == NULL || (len != 0 && data == NULL) || key_len == 0 || key_len > INT_MAX || out_len != SHA1_SIZE)
    return BC_ERR_INVALID;
  const struct bc_evp_api *e = bc_evp_any();
  if (e == NULL) return BC_ERR_UNAVAILABLE;

  /* RFC 2104 over BoringSSL/OpenSSL SHA1_Init avoids OpenSSL 3 per-call EVP_MAC provider fetches. */
  if (e->SHA1_Init != NULL) {
    uint64_t ctx[16];
    uint8_t kblock[64] = {0};
    uint8_t ipad[64];
    uint8_t opad[64];
    uint8_t inner[SHA1_SIZE];
    int ok = 1;
    if (key_len > sizeof kblock) {
      ok = e->SHA1_Init(ctx) == 1 && e->SHA1_Update(ctx, key, key_len) == 1 && e->SHA1_Final(kblock, ctx) == 1;
    } else {
      memcpy(kblock, key, key_len);
    }
    for (size_t i = 0; i < sizeof kblock; i++) {
      ipad[i] = (uint8_t)(kblock[i] ^ 0x36u);
      opad[i] = (uint8_t)(kblock[i] ^ 0x5cu);
    }
    ok = ok && e->SHA1_Init(ctx) == 1 && e->SHA1_Update(ctx, ipad, sizeof ipad) == 1 &&
         (len == 0 || e->SHA1_Update(ctx, data, len) == 1) && e->SHA1_Final(inner, ctx) == 1 && e->SHA1_Init(ctx) == 1 &&
         e->SHA1_Update(ctx, opad, sizeof opad) == 1 && e->SHA1_Update(ctx, inner, sizeof inner) == 1 &&
         e->SHA1_Final(out, ctx) == 1;
    bc_volatile_zero((uint8_t *)ctx, sizeof ctx);
    bc_volatile_zero(kblock, sizeof kblock);
    bc_volatile_zero(ipad, sizeof ipad);
    bc_volatile_zero(opad, sizeof opad);
    bc_volatile_zero(inner, sizeof inner);
    if (!ok) bc_volatile_zero(out, out_len);
    return ok ? BC_OK : BC_ERR_FAILED;
  }

  return evp_hmac(e, e->md_sha1, key, key_len, data, len, out, out_len);
}

int bc_hkdf_sha256(const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len, const uint8_t *info,
                   size_t info_len, uint8_t *out, size_t out_len) {
  if (ikm == NULL || out == NULL || (salt_len != 0 && salt == NULL) || (info_len != 0 && info == NULL) || ikm_len == 0 ||
      ikm_len > INT_MAX || salt_len > INT_MAX || info_len > 1024 || out_len == 0 || out_len > 255 * SHA256_SIZE)
    return BC_ERR_INVALID;

  /* Priority 1: libsodium (RFC 5869 Extract + Expand over libsodium HMAC-SHA256). */
  const struct bc_sodium_api *s = bc_sodium();
  if (s != NULL) {
    static const uint8_t zeros[SHA256_SIZE];
    uint8_t prk[SHA256_SIZE];
    uint8_t prev[SHA256_SIZE];
    uint64_t stack_state[64];
    uint64_t stack_base[64];
    size_t sz = s->hmacsha256_statebytes;
    void *state = sz <= sizeof stack_state ? (void *)stack_state : calloc(1, sz);
    if (state == NULL) return BC_ERR_FAILED;

    const uint8_t *eff_salt = salt_len == 0 ? zeros : salt;
    size_t eff_salt_len = salt_len == 0 ? sizeof zeros : salt_len;
    int ok = sodium_hmac_sha256_with_state(s, state, eff_salt, eff_salt_len, ikm, ikm_len, prk) == BC_OK;

    /* Pre-hash the PRK ipad/opad state once when Expand needs multiple blocks. */
    void *base_state = NULL;
    if (ok && out_len > SHA256_SIZE) {
      base_state = sz <= sizeof stack_base ? (void *)stack_base : calloc(1, sz);
      if (base_state == NULL) {
        ok = 0;
      } else {
        ok = s->crypto_auth_hmacsha256_init(base_state, prk, sizeof prk) == 0;
      }
    }

    size_t pos = 0;
    uint8_t counter = 1;
    while (ok && pos < out_len) {
      if (base_state != NULL) {
        memcpy(state, base_state, sz);
      } else {
        ok = s->crypto_auth_hmacsha256_init(state, prk, sizeof prk) == 0;
      }
      ok = ok && (counter == 1 || s->crypto_auth_hmacsha256_update(state, prev, sizeof prev) == 0) &&
           (info_len == 0 || s->crypto_auth_hmacsha256_update(state, info, (unsigned long long)info_len) == 0) &&
           s->crypto_auth_hmacsha256_update(state, &counter, 1) == 0 &&
           s->crypto_auth_hmacsha256_final(state, prev) == 0;
      if (ok) {
        size_t chunk = out_len - pos < SHA256_SIZE ? out_len - pos : SHA256_SIZE;
        memcpy(out + pos, prev, chunk);
        pos += chunk;
        counter++;
      }
    }
    if (base_state != NULL) {
      bc_volatile_zero((uint8_t *)base_state, sz);
      if (base_state != (void *)stack_base) free(base_state);
    }
    bc_volatile_zero((uint8_t *)state, sz);
    bc_volatile_zero(prk, sizeof prk);
    bc_volatile_zero(prev, sizeof prev);
    if (state != (void *)stack_state) free(state);
    if (!ok) bc_volatile_zero(out, out_len);
    return ok ? BC_OK : BC_ERR_FAILED;
  }

  /* Priority 3: BoringSSL direct HKDF(). */
  const struct bc_evp_api *e = bc_evp_any();
  if (e == NULL) return BC_ERR_UNAVAILABLE;
  e->ERR_clear_error();
  if (e->is_boringssl) {
    int ok = e->HKDF(out, out_len, e->md_sha256, ikm, ikm_len, salt_len == 0 ? NULL : salt, salt_len,
                     info_len == 0 ? NULL : info, info_len) == 1;
    if (!ok) e->OPENSSL_cleanse(out, out_len);
    return ok ? BC_OK : BC_ERR_FAILED;
  }

  /* Priority 4: OpenSSL 3 EVP_PKEY_HKDF. */
  EVP_PKEY_CTX *ctx = e->EVP_PKEY_CTX_new_id(PKEY_HKDF, NULL);
  size_t written = out_len;
  int ok = ctx != NULL && e->EVP_PKEY_derive_init(ctx) == 1 && e->EVP_PKEY_CTX_set_hkdf_md(ctx, e->md_sha256) == 1 &&
           (salt_len == 0 || e->EVP_PKEY_CTX_set1_hkdf_salt(ctx, salt, (int)salt_len) == 1) &&
           e->EVP_PKEY_CTX_set1_hkdf_key(ctx, ikm, (int)ikm_len) == 1 &&
           (info_len == 0 || e->EVP_PKEY_CTX_add1_hkdf_info(ctx, info, (int)info_len) == 1) &&
           e->EVP_PKEY_derive(ctx, out, &written) == 1 && written == out_len;
  e->EVP_PKEY_CTX_free(ctx);
  if (!ok) e->OPENSSL_cleanse(out, out_len);
  return ok ? BC_OK : BC_ERR_FAILED;
}

int bc_scrypt(const uint8_t *password, size_t password_len, const uint8_t *salt, size_t salt_len, uint32_t log_n, uint32_t r,
              uint32_t p, uint8_t *out, size_t out_len) {
  if (out == NULL || (password_len != 0 && password == NULL) || (salt_len != 0 && salt == NULL) || log_n < 1 || log_n > 20 ||
      r < 1 || r > 8 || p < 1 || p > 16 || out_len == 0)
    return BC_ERR_INVALID;
  uint64_t n = (uint64_t)1 << log_n;
  const uint8_t *pw = password_len == 0 ? (const uint8_t *)"" : password;
  const uint8_t *sl = salt_len == 0 ? (const uint8_t *)"" : salt;

  const struct bc_sodium_api *s = bc_sodium();
  if (s != NULL) {
    int ok = s->crypto_pwhash_scryptsalsa208sha256_ll(pw, password_len, sl, salt_len, n, r, p, out, out_len) == 0;
    if (!ok) s->sodium_memzero(out, out_len);
    return ok ? BC_OK : BC_ERR_FAILED;
  }

  const struct bc_evp_api *e = bc_evp_any();
  if (e == NULL) return BC_ERR_UNAVAILABLE;
  uint64_t memory = 128 * (uint64_t)r * (n + p + 2) + SCRYPT_SLACK;
  e->ERR_clear_error();
  int ok = e->EVP_PBE_scrypt((const char *)pw, password_len, sl, salt_len, n, r, p, memory, out, out_len) == 1;
  e->ERR_clear_error();
  if (!ok) e->OPENSSL_cleanse(out, out_len);
  return ok ? BC_OK : BC_ERR_FAILED;
}

/* -------------------------------------------------------------------------
 * Ed25519 & X25519
 * ------------------------------------------------------------------------- */
static int evp_public_from_private(const struct bc_evp_api *e, int type, const uint8_t *key, size_t key_len, uint8_t *out,
                                   size_t out_len) {
  e->ERR_clear_error();
  EVP_PKEY *pkey = e->EVP_PKEY_new_raw_private_key(type, NULL, key, key_len);
  size_t written = out_len;
  int ok = pkey != NULL && e->EVP_PKEY_get_raw_public_key(pkey, out, &written) == 1 && written == KEY_SIZE;
  e->EVP_PKEY_free(pkey);
  if (!ok) e->OPENSSL_cleanse(out, out_len);
  return ok ? BC_OK : BC_ERR_FAILED;
}

int bc_ed25519_public(const uint8_t *seed, size_t seed_len, uint8_t *out, size_t out_len) {
  if (seed == NULL || out == NULL || seed_len != KEY_SIZE || out_len != KEY_SIZE) return BC_ERR_INVALID;
  const struct bc_sodium_api *s = bc_sodium();
  if (s != NULL) {
    uint8_t sk[64];
    int ok = s->crypto_sign_ed25519_seed_keypair(out, sk, seed) == 0;
    s->sodium_memzero(sk, sizeof sk);
    if (!ok) s->sodium_memzero(out, out_len);
    return ok ? BC_OK : BC_ERR_FAILED;
  }
  const struct bc_evp_api *e = bc_evp_any();
  if (e == NULL) return BC_ERR_UNAVAILABLE;
  return evp_public_from_private(e, bc_nid_ed25519(e), seed, seed_len, out, out_len);
}

int bc_ed25519_sign(const uint8_t *seed, size_t seed_len, const uint8_t *msg, size_t msg_len, uint8_t *out, size_t out_len) {
  if (seed == NULL || out == NULL || (msg_len != 0 && msg == NULL) || seed_len != KEY_SIZE || out_len != SIGNATURE_SIZE)
    return BC_ERR_INVALID;
  const uint8_t *m = msg_len == 0 ? (const uint8_t *)"" : msg;
  const struct bc_sodium_api *s = bc_sodium();
  if (s != NULL) {
    uint8_t pk[KEY_SIZE], sk[64];
    unsigned long long sig_len = 0;
    int ok = s->crypto_sign_ed25519_seed_keypair(pk, sk, seed) == 0 &&
             s->crypto_sign_ed25519_detached(out, &sig_len, m, (unsigned long long)msg_len, sk) == 0 &&
             sig_len == SIGNATURE_SIZE;
    s->sodium_memzero(sk, sizeof sk);
    s->sodium_memzero(pk, sizeof pk);
    if (!ok) s->sodium_memzero(out, out_len);
    return ok ? BC_OK : BC_ERR_FAILED;
  }

  const struct bc_evp_api *e = bc_evp_any();
  if (e == NULL) return BC_ERR_UNAVAILABLE;
  e->ERR_clear_error();
  EVP_PKEY *pkey = e->EVP_PKEY_new_raw_private_key(bc_nid_ed25519(e), NULL, seed, seed_len);
  EVP_MD_CTX *ctx = e->EVP_MD_CTX_new();
  size_t written = out_len;
  int ok = pkey != NULL && ctx != NULL && e->EVP_DigestSignInit(ctx, NULL, NULL, NULL, pkey) == 1 &&
           e->EVP_DigestSign(ctx, out, &written, m, msg_len) == 1 && written == SIGNATURE_SIZE;
  e->EVP_MD_CTX_free(ctx);
  e->EVP_PKEY_free(pkey);
  if (!ok) e->OPENSSL_cleanse(out, out_len);
  return ok ? BC_OK : BC_ERR_FAILED;
}

int bc_ed25519_verify(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len, const uint8_t *sig,
                      size_t sig_len) {
  if (key == NULL || sig == NULL || (msg_len != 0 && msg == NULL) || key_len != KEY_SIZE || sig_len != SIGNATURE_SIZE)
    return BC_ERR_INVALID;
  const uint8_t *m = msg_len == 0 ? (const uint8_t *)"" : msg;
  const struct bc_sodium_api *s = bc_sodium();
  if (s != NULL) {
    return s->crypto_sign_ed25519_verify_detached(sig, m, (unsigned long long)msg_len, key) == 0 ? BC_OK : BC_ERR_REFUSED;
  }

  const struct bc_evp_api *e = bc_evp_any();
  if (e == NULL) return BC_ERR_UNAVAILABLE;
  e->ERR_clear_error();
  EVP_PKEY *pkey = e->EVP_PKEY_new_raw_public_key(bc_nid_ed25519(e), NULL, key, key_len);
  EVP_MD_CTX *ctx = e->EVP_MD_CTX_new();
  int ok = pkey != NULL && ctx != NULL && e->EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, pkey) == 1 &&
           e->EVP_DigestVerify(ctx, sig, sig_len, m, msg_len) == 1;
  e->EVP_MD_CTX_free(ctx);
  e->EVP_PKEY_free(pkey);
  e->ERR_clear_error();
  return ok ? BC_OK : BC_ERR_REFUSED;
}

int bc_ed25519_to_x25519(const uint8_t *key, size_t key_len, uint8_t *out, size_t out_len) {
  if (key == NULL || out == NULL || key_len != KEY_SIZE || out_len != KEY_SIZE) return BC_ERR_INVALID;
  const struct bc_sodium_api *s = bc_sodium();
  if (s != NULL) {
    if (s->crypto_sign_ed25519_pk_to_curve25519(out, key) == 0) return BC_OK;
    s->sodium_memzero(out, out_len);
    return BC_ERR_REFUSED;
  }
  const struct bc_evp_api *e = bc_evp_any();
  if (e == NULL) return BC_ERR_UNAVAILABLE;
  return bc_ed25519_to_x25519_bn(e, key, key_len, out, out_len);
}

int bc_x25519_public(const uint8_t *key, size_t key_len, uint8_t *out, size_t out_len) {
  if (key == NULL || out == NULL || key_len != KEY_SIZE || out_len != KEY_SIZE) return BC_ERR_INVALID;
  const struct bc_sodium_api *s = bc_sodium();
  if (s != NULL) {
    int ok = s->crypto_scalarmult_curve25519_base(out, key) == 0;
    if (!ok) s->sodium_memzero(out, out_len);
    return ok ? BC_OK : BC_ERR_FAILED;
  }
  const struct bc_evp_api *e = bc_evp_any();
  if (e == NULL) return BC_ERR_UNAVAILABLE;
  return evp_public_from_private(e, bc_nid_x25519(e), key, key_len, out, out_len);
}

int bc_x25519_shared(const uint8_t *key, size_t key_len, const uint8_t *peer, size_t peer_len, uint8_t *out, size_t out_len) {
  if (key == NULL || peer == NULL || out == NULL || key_len != KEY_SIZE || peer_len != KEY_SIZE || out_len != KEY_SIZE)
    return BC_ERR_INVALID;
  const struct bc_sodium_api *s = bc_sodium();
  if (s != NULL) {
    /* libsodium returns -1 when the resulting shared secret is all zeros. */
    if (s->crypto_scalarmult_curve25519(out, key, peer) == 0) return BC_OK;
    s->sodium_memzero(out, out_len);
    return BC_ERR_REFUSED;
  }

  const struct bc_evp_api *e = bc_evp_any();
  if (e == NULL) return BC_ERR_UNAVAILABLE;
  e->ERR_clear_error();
  EVP_PKEY *own = e->EVP_PKEY_new_raw_private_key(bc_nid_x25519(e), NULL, key, key_len);
  EVP_PKEY *other = e->EVP_PKEY_new_raw_public_key(bc_nid_x25519(e), NULL, peer, peer_len);
  EVP_PKEY_CTX *ctx = own != NULL && other != NULL ? e->EVP_PKEY_CTX_new(own, NULL) : NULL;
  size_t written = out_len;
  int ok = ctx != NULL && e->EVP_PKEY_derive_init(ctx) == 1 && e->EVP_PKEY_derive_set_peer(ctx, other) == 1 &&
           e->EVP_PKEY_derive(ctx, out, &written) == 1 && written == KEY_SIZE;
  e->EVP_PKEY_CTX_free(ctx);
  e->EVP_PKEY_free(other);
  e->EVP_PKEY_free(own);
  e->ERR_clear_error();

  uint8_t any = 0;
  for (size_t i = 0; i < out_len; i++) any |= out[i];
  if (!ok || any == 0) {
    e->OPENSSL_cleanse(out, out_len);
    return BC_ERR_REFUSED;
  }
  return BC_OK;
}

/* -------------------------------------------------------------------------
 * HChaCha20, AEAD (ChaCha20-Poly1305, AES-128/256-GCM, XChaCha20-Poly1305), AES-128-CTR, AES-256 block
 * ------------------------------------------------------------------------- */
static uint32_t load32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void store32(uint8_t *p, uint32_t v) {
  for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i));
}

int bc_hchacha20(const uint8_t *key, size_t key_len, const uint8_t *nonce, size_t nonce_len, uint8_t *out, size_t out_len) {
  if (key == NULL || nonce == NULL || out == NULL || key_len != KEY_SIZE || nonce_len != 16 || out_len != KEY_SIZE)
    return BC_ERR_INVALID;
  const struct bc_sodium_api *s = bc_sodium();
  if (s != NULL) {
    return s->crypto_core_hchacha20(out, nonce, key, NULL) == 0 ? BC_OK : BC_ERR_FAILED;
  }

  const struct bc_evp_api *b = bc_boringssl();
  if (b != NULL && b->CRYPTO_hchacha20 != NULL) {
    b->CRYPTO_hchacha20(out, key, nonce);
    return BC_OK;
  }

  const struct bc_evp_api *e = bc_openssl();
  if (e == NULL) return BC_ERR_UNAVAILABLE;

  static const uint32_t sigma[4] = {0x61707865, 0x3320646e, 0x79622d32, 0x6b206574};
  static const uint8_t zeros[64];
  uint8_t block[64];
  int n = 0;
  EVP_CIPHER_CTX *ctx = e->EVP_CIPHER_CTX_new();
  int ok = ctx != NULL && e->EVP_CipherInit_ex(ctx, e->cipher_chacha20, NULL, key, nonce, 1) == 1 &&
           e->EVP_CipherUpdate(ctx, block, &n, zeros, sizeof zeros) == 1 && n == (int)sizeof block;
  e->EVP_CIPHER_CTX_free(ctx);
  for (int i = 0; ok && i < 4; i++) {
    store32(out + 4 * i, load32(block + 4 * i) - sigma[i]);
    store32(out + 16 + 4 * i, load32(block + 48 + 4 * i) - load32(nonce + 4 * i));
  }
  e->OPENSSL_cleanse(block, sizeof block);
  return ok ? BC_OK : BC_ERR_FAILED;
}

/* aead_key_size returns the key length for kind, or 0 when kind is unknown. */
static size_t aead_key_size(uint32_t kind) {
  switch (kind) {
    case BC_AEAD_AES128_GCM: return AES128_KEY_SIZE;
    case BC_AEAD_CHACHA20_POLY1305:
    case BC_AEAD_AES256_GCM:
    case BC_AEAD_XCHACHA20_POLY1305: return KEY_SIZE;
    default: return 0;
  }
}

/* OpenSSL has no XChaCha20-Poly1305, so its callers compose that kind and never pass it here. */
static const EVP_CIPHER *openssl_aead(const struct bc_evp_api *e, uint32_t kind) {
  switch (kind) {
    case BC_AEAD_CHACHA20_POLY1305: return e->cipher_chacha20_poly1305;
    case BC_AEAD_AES128_GCM: return e->cipher_aes_128_gcm;
    case BC_AEAD_AES256_GCM: return e->cipher_aes_256_gcm;
    default: return NULL;
  }
}

static const EVP_AEAD *boringssl_aead(const struct bc_evp_api *e, uint32_t kind) {
  switch (kind) {
    case BC_AEAD_CHACHA20_POLY1305: return e->EVP_aead_chacha20_poly1305();
    case BC_AEAD_AES128_GCM: return e->EVP_aead_aes_128_gcm();
    case BC_AEAD_AES256_GCM: return e->EVP_aead_aes_256_gcm();
    default: return e->EVP_aead_xchacha20_poly1305();
  }
}

static int evp_aead_seal_openssl(const struct bc_evp_api *e, uint32_t kind, const uint8_t *key, const uint8_t *nonce,
                                 const uint8_t *ad, size_t ad_len, const uint8_t *in, size_t in_len, uint8_t *out,
                                 size_t out_len) {
  const EVP_CIPHER *cipher = openssl_aead(e, kind);
  if (cipher == NULL) return BC_ERR_INVALID;
  EVP_CIPHER_CTX *ctx = e->EVP_CIPHER_CTX_new();
  int covered = 0, n = 0, tail = 0; /* covered receives ad_len and is not output length. */
  /* AES-128/256-GCM and ChaCha20-Poly1305 all default to 12-byte IVs in OpenSSL 3/4. */
  int ok = ctx != NULL && e->EVP_CipherInit_ex(ctx, cipher, NULL, key, nonce, 1) == 1 &&
           (ad_len == 0 || e->EVP_CipherUpdate(ctx, NULL, &covered, ad, (int)ad_len) == 1) &&
           (in_len == 0 || e->EVP_CipherUpdate(ctx, out, &n, in, (int)in_len) == 1) &&
           e->EVP_CipherFinal_ex(ctx, out + n, &tail) == 1 && (size_t)n + (size_t)tail == in_len &&
           e->EVP_CIPHER_CTX_ctrl(ctx, CTRL_GET_TAG, TAG_SIZE, out + in_len) == 1;
  e->EVP_CIPHER_CTX_free(ctx);
  if (!ok) {
    e->ERR_clear_error();
    e->OPENSSL_cleanse(out, out_len);
  }
  return ok ? BC_OK : BC_ERR_FAILED;
}

static int evp_aead_open_openssl(const struct bc_evp_api *e, uint32_t kind, const uint8_t *key, const uint8_t *nonce,
                                 const uint8_t *ad, size_t ad_len, const uint8_t *in, size_t in_len, uint8_t *out,
                                 size_t out_len) {
  (void)in_len;
  const EVP_CIPHER *cipher = openssl_aead(e, kind);
  if (cipher == NULL) return BC_ERR_INVALID;
  EVP_CIPHER_CTX *ctx = e->EVP_CIPHER_CTX_new();
  uint8_t tag[TAG_SIZE], none[1];
  memcpy(tag, in + out_len, TAG_SIZE);
  uint8_t *plain = out_len == 0 ? none : out;
  int covered = 0, n = 0, tail = 0; /* covered receives ad_len and is not output length. */
  int ok = ctx != NULL && e->EVP_CipherInit_ex(ctx, cipher, NULL, key, nonce, 0) == 1 &&
           (ad_len == 0 || e->EVP_CipherUpdate(ctx, NULL, &covered, ad, (int)ad_len) == 1) &&
           (out_len == 0 || e->EVP_CipherUpdate(ctx, plain, &n, in, (int)out_len) == 1) &&
           e->EVP_CIPHER_CTX_ctrl(ctx, CTRL_SET_TAG, TAG_SIZE, tag) == 1 &&
           e->EVP_CipherFinal_ex(ctx, plain + n, &tail) == 1 && (size_t)n + (size_t)tail == out_len;
  e->EVP_CIPHER_CTX_free(ctx);
  if (!ok) {
    e->ERR_clear_error();
    if (out_len != 0) e->OPENSSL_cleanse(out, out_len);
  }
  return ok ? BC_OK : BC_ERR_REFUSED;
}

int bc_aead_seal(uint32_t kind, const uint8_t *key, size_t key_len, const uint8_t *nonce, size_t nonce_len, const uint8_t *ad,
                 size_t ad_len, const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len) {
  size_t need_nonce = kind == BC_AEAD_XCHACHA20_POLY1305 ? XNONCE_SIZE : NONCE_SIZE;
  size_t need_key = aead_key_size(kind);
  if (key == NULL || nonce == NULL || out == NULL || (ad_len != 0 && ad == NULL) || (in_len != 0 && in == NULL) ||
      need_key == 0 || key_len != need_key || nonce_len != need_nonce || ad_len > INT_MAX || in_len > INT_MAX - TAG_SIZE ||
      out_len != in_len + TAG_SIZE)
    return BC_ERR_INVALID;

  const uint8_t *adp = ad_len == 0 ? NULL : ad;
  const uint8_t *inp = in_len == 0 ? (const uint8_t *)"" : in;

  /* Priority 1: libsodium. */
  const struct bc_sodium_api *s = bc_sodium();
  if (s != NULL) {
    unsigned long long written = 0;
    if (kind == BC_AEAD_CHACHA20_POLY1305) {
      int ok = s->crypto_aead_chacha20poly1305_ietf_encrypt(out, &written, inp, (unsigned long long)in_len, adp,
                                                            (unsigned long long)ad_len, NULL, nonce, key) == 0 &&
               written == out_len;
      if (!ok) s->sodium_memzero(out, out_len);
      return ok ? BC_OK : BC_ERR_FAILED;
    }
    if (kind == BC_AEAD_XCHACHA20_POLY1305 && s->has_xchacha) {
      int ok = s->crypto_aead_xchacha20poly1305_ietf_encrypt(out, &written, inp, (unsigned long long)in_len, adp,
                                                             (unsigned long long)ad_len, NULL, nonce, key) == 0 &&
               written == out_len;
      if (!ok) s->sodium_memzero(out, out_len);
      return ok ? BC_OK : BC_ERR_FAILED;
    }
    if (kind == BC_AEAD_AES256_GCM && s->has_aes256gcm) {
      int ok = s->crypto_aead_aes256gcm_encrypt(out, &written, inp, (unsigned long long)in_len, adp,
                                                (unsigned long long)ad_len, NULL, nonce, key) == 0 &&
               written == out_len;
      if (!ok) s->sodium_memzero(out, out_len);
      return ok ? BC_OK : BC_ERR_FAILED;
    }
  }

  /* Priority 3: BoringSSL EVP_AEAD. */
  const struct bc_evp_api *e = bc_evp_any();
  if (e == NULL) return BC_ERR_UNAVAILABLE;
  if (e->is_boringssl) {
    EVP_AEAD_CTX *ctx = e->EVP_AEAD_CTX_new(boringssl_aead(e, kind), key, key_len, TAG_SIZE);
    size_t written = 0;
    int ok = ctx != NULL &&
             e->EVP_AEAD_CTX_seal(ctx, out, &written, out_len, nonce, nonce_len, inp, in_len, adp, ad_len) == 1 &&
             written == out_len;
    e->EVP_AEAD_CTX_free(ctx);
    if (!ok) e->OPENSSL_cleanse(out, out_len);
    return ok ? BC_OK : BC_ERR_FAILED;
  }

  /* Priority 4: OpenSSL 3 (XChaCha20-Poly1305 composes HChaCha20 + ChaCha20-Poly1305). */
  if (kind == BC_AEAD_XCHACHA20_POLY1305) {
    uint8_t subkey[KEY_SIZE];
    uint8_t subnonce[NONCE_SIZE] = {0};
    int st = bc_hchacha20(key, KEY_SIZE, nonce, 16, subkey, KEY_SIZE);
    if (st != BC_OK) return st;
    memcpy(subnonce + 4, nonce + 16, 8);
    st = evp_aead_seal_openssl(e, BC_AEAD_CHACHA20_POLY1305, subkey, subnonce, ad, ad_len, in, in_len, out, out_len);
    e->OPENSSL_cleanse(subkey, sizeof subkey);
    return st;
  }
  return evp_aead_seal_openssl(e, kind, key, nonce, ad, ad_len, in, in_len, out, out_len);
}

int bc_aead_open(uint32_t kind, const uint8_t *key, size_t key_len, const uint8_t *nonce, size_t nonce_len, const uint8_t *ad,
                 size_t ad_len, const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len) {
  size_t need_nonce = kind == BC_AEAD_XCHACHA20_POLY1305 ? XNONCE_SIZE : NONCE_SIZE;
  size_t need_key = aead_key_size(kind);
  if (key == NULL || nonce == NULL || in == NULL || (ad_len != 0 && ad == NULL) || (out_len != 0 && out == NULL) ||
      need_key == 0 || key_len != need_key || nonce_len != need_nonce || ad_len > INT_MAX || in_len > INT_MAX ||
      in_len < TAG_SIZE || out_len != in_len - TAG_SIZE)
    return BC_ERR_INVALID;

  const uint8_t *adp = ad_len == 0 ? NULL : ad;
  uint8_t none[1];
  uint8_t *outp = out_len == 0 ? none : out;

  /* Priority 1: libsodium. */
  const struct bc_sodium_api *s = bc_sodium();
  if (s != NULL) {
    unsigned long long written = 0;
    if (kind == BC_AEAD_CHACHA20_POLY1305) {
      int ok = s->crypto_aead_chacha20poly1305_ietf_decrypt(outp, &written, NULL, in, (unsigned long long)in_len, adp,
                                                            (unsigned long long)ad_len, nonce, key) == 0 &&
               written == out_len;
      if (!ok && out_len != 0) s->sodium_memzero(out, out_len);
      return ok ? BC_OK : BC_ERR_REFUSED;
    }
    if (kind == BC_AEAD_XCHACHA20_POLY1305 && s->has_xchacha) {
      int ok = s->crypto_aead_xchacha20poly1305_ietf_decrypt(outp, &written, NULL, in, (unsigned long long)in_len, adp,
                                                             (unsigned long long)ad_len, nonce, key) == 0 &&
               written == out_len;
      if (!ok && out_len != 0) s->sodium_memzero(out, out_len);
      return ok ? BC_OK : BC_ERR_REFUSED;
    }
    if (kind == BC_AEAD_AES256_GCM && s->has_aes256gcm) {
      int ok = s->crypto_aead_aes256gcm_decrypt(outp, &written, NULL, in, (unsigned long long)in_len, adp,
                                                (unsigned long long)ad_len, nonce, key) == 0 &&
               written == out_len;
      if (!ok && out_len != 0) s->sodium_memzero(out, out_len);
      return ok ? BC_OK : BC_ERR_REFUSED;
    }
  }

  /* Priority 3: BoringSSL EVP_AEAD. */
  const struct bc_evp_api *e = bc_evp_any();
  if (e == NULL) return BC_ERR_UNAVAILABLE;
  if (e->is_boringssl) {
    EVP_AEAD_CTX *ctx = e->EVP_AEAD_CTX_new(boringssl_aead(e, kind), key, key_len, TAG_SIZE);
    size_t written = 0;
    int ok = ctx != NULL &&
             e->EVP_AEAD_CTX_open(ctx, outp, &written, out_len, nonce, nonce_len, in, in_len, adp, ad_len) == 1 &&
             written == out_len;
    e->EVP_AEAD_CTX_free(ctx);
    if (!ok && out_len != 0) e->OPENSSL_cleanse(out, out_len);
    return ok ? BC_OK : BC_ERR_REFUSED;
  }

  /* Priority 4: OpenSSL 3. */
  if (kind == BC_AEAD_XCHACHA20_POLY1305) {
    uint8_t subkey[KEY_SIZE];
    uint8_t subnonce[NONCE_SIZE] = {0};
    int st = bc_hchacha20(key, KEY_SIZE, nonce, 16, subkey, KEY_SIZE);
    if (st != BC_OK) return st;
    memcpy(subnonce + 4, nonce + 16, 8);
    st = evp_aead_open_openssl(e, BC_AEAD_CHACHA20_POLY1305, subkey, subnonce, ad, ad_len, in, in_len, out, out_len);
    e->OPENSSL_cleanse(subkey, sizeof subkey);
    return st;
  }
  return evp_aead_open_openssl(e, kind, key, nonce, ad, ad_len, in, in_len, out, out_len);
}

/* AES-CTR is its own inverse, so one call both encrypts and decrypts data in place. */
int bc_aes128_ctr(const uint8_t *key, size_t key_len, const uint8_t *counter, size_t counter_len, uint8_t *data, size_t len) {
  if (key == NULL || counter == NULL || (len != 0 && data == NULL) || key_len != AES128_KEY_SIZE ||
      counter_len != AES_BLOCK_SIZE || len > INT_MAX)
    return BC_ERR_INVALID;
  const struct bc_evp_api *e = bc_evp_any();
  if (e == NULL) return BC_ERR_UNAVAILABLE;
  if (len == 0) return BC_OK;

  int n = 0;
  EVP_CIPHER_CTX *ctx = e->EVP_CIPHER_CTX_new();
  int ok = ctx != NULL && e->EVP_CipherInit_ex(ctx, e->cipher_aes_128_ctr, NULL, key, counter, 1) == 1 &&
           e->EVP_CipherUpdate(ctx, data, &n, data, (int)len) == 1 && (size_t)n == len;
  e->EVP_CIPHER_CTX_free(ctx);
  if (!ok) {
    e->ERR_clear_error();
    e->OPENSSL_cleanse(data, len);
  }
  return ok ? BC_OK : BC_ERR_FAILED;
}

int bc_aes256_block(uint32_t encrypt, const uint8_t *key, size_t key_len, uint8_t *block, size_t block_len) {
  const struct bc_evp_api *e = bc_evp_any();
  if (e == NULL) return BC_ERR_UNAVAILABLE;
  if (key == NULL || block == NULL || key_len != KEY_SIZE || block_len != 16) return BC_ERR_INVALID;

  uint8_t in[16];
  memcpy(in, block, sizeof in);
  int n = 0;
  EVP_CIPHER_CTX *ctx = e->EVP_CIPHER_CTX_new();
  int ok = ctx != NULL && e->EVP_CipherInit_ex(ctx, e->cipher_aes_256_ecb, NULL, key, NULL, encrypt != 0) == 1 &&
           e->EVP_CIPHER_CTX_set_padding(ctx, 0) == 1 && e->EVP_CipherUpdate(ctx, block, &n, in, 16) == 1 && n == 16;
  e->EVP_CIPHER_CTX_free(ctx);
  bc_volatile_zero(in, sizeof in);
  if (!ok) e->ERR_clear_error();
  return ok ? BC_OK : BC_ERR_FAILED;
}
#else
typedef int bc_native_crypto_unused;
#endif
