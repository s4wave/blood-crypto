/* WebAssembly / WebCrypto backend shim for blood-crypto.
 *
 * Compiles with zero POSIX or OS headers on wasm32-unknown-unknown (and
 * wasm32-wasip1). BLAKE3 1.8.9, memory cleansing, and constant-time equality
 * execute entirely inside WASM with no JS calls; all other supported
 * primitives dispatch to the "blood_crypto" host import module implemented by
 * wasm/webcrypto.mjs using Web Crypto API + WebAssembly JSPI.
 */
#ifdef __wasm__

#include "../native/api.h"

#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "../blake3/blake3.h"

#ifdef __wasi__
#include <stdlib.h>
static void *bc_alloc(size_t size, size_t align) {
  (void)align;
  return size == 0 ? NULL : malloc(size);
}
static void bc_free(void *ptr, size_t size) {
  (void)size;
  free(ptr);
}
#else
/* Provided by Blood's freestanding wasm32 runtime. */
extern void *blood_alloc(size_t size, size_t align);
extern void blood_free(void *ptr, size_t size);
static void *bc_alloc(size_t size, size_t align) { return size == 0 ? NULL : blood_alloc(size, align); }
static void bc_free(void *ptr, size_t size) {
  if (ptr != NULL) blood_free(ptr, size);
}
#endif

#define BC_IMPORT(name) __attribute__((import_module("blood_crypto"), import_name(name)))

BC_IMPORT("bc_available_backends") extern uint32_t bc_host_available_backends(void);
BC_IMPORT("bc_backend_for") extern uint32_t bc_host_backend_for(uint32_t cap);
BC_IMPORT("bc_random") extern int32_t bc_host_random(uint8_t *out, size_t out_len);
BC_IMPORT("bc_digest") extern int32_t bc_host_digest(uint32_t kind, const uint8_t *data, size_t len, uint8_t *out, size_t out_len);
BC_IMPORT("bc_hmac_sha256")
extern int32_t bc_host_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data, size_t len, uint8_t *out,
                                   size_t out_len);
BC_IMPORT("bc_hkdf_sha256")
extern int32_t bc_host_hkdf_sha256(const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len,
                                   const uint8_t *info, size_t info_len, uint8_t *out, size_t out_len);
BC_IMPORT("bc_ed25519_public")
extern int32_t bc_host_ed25519_public(const uint8_t *seed, size_t seed_len, uint8_t *out, size_t out_len);
BC_IMPORT("bc_ed25519_sign")
extern int32_t bc_host_ed25519_sign(const uint8_t *seed, size_t seed_len, const uint8_t *msg, size_t msg_len, uint8_t *out,
                                    size_t out_len);
BC_IMPORT("bc_ed25519_verify")
extern int32_t bc_host_ed25519_verify(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len,
                                      const uint8_t *sig, size_t sig_len);
BC_IMPORT("bc_x25519_public")
extern int32_t bc_host_x25519_public(const uint8_t *key, size_t key_len, uint8_t *out, size_t out_len);
BC_IMPORT("bc_x25519_shared")
extern int32_t bc_host_x25519_shared(const uint8_t *key, size_t key_len, const uint8_t *peer, size_t peer_len, uint8_t *out,
                                     size_t out_len);
BC_IMPORT("bc_aead_seal")
extern int32_t bc_host_aead_seal(uint32_t kind, const uint8_t *key, size_t key_len, const uint8_t *nonce, size_t nonce_len,
                                 const uint8_t *ad, size_t ad_len, const uint8_t *in, size_t in_len, uint8_t *out,
                                 size_t out_len);
BC_IMPORT("bc_aead_open")
extern int32_t bc_host_aead_open(uint32_t kind, const uint8_t *key, size_t key_len, const uint8_t *nonce, size_t nonce_len,
                                 const uint8_t *ad, size_t ad_len, const uint8_t *in, size_t in_len, uint8_t *out,
                                 size_t out_len);

enum {
  KEY_SIZE = 32,
  SIGNATURE_SIZE = 64,
  NONCE_SIZE = 12,
  TAG_SIZE = 16,
  SHA256_SIZE = 32,
  SHA256_STATE_BYTES = 256,
  SHA256_STATE_HEADER = 8,
  SHA256_STATE_INLINE_CAP = SHA256_STATE_BYTES - SHA256_STATE_HEADER
};

static void *(*const volatile bc_volatile_memset)(void *, int, size_t) = memset;

void bc_volatile_zero(uint8_t *data, size_t len) {
  if (len == 0 || data == NULL) return;
  bc_volatile_memset(data, 0, len);
}

uint32_t bc_available_backends(void) { return bc_host_available_backends(); }

uint32_t bc_backend_for(uint32_t cap) { return bc_host_backend_for(cap); }

int bc_random(uint8_t *out, size_t out_len) {
  if (out_len == 0) return BC_OK;
  if (out == NULL) return BC_ERR_INVALID;
  return bc_host_random(out, out_len);
}

int bc_cleanse(uint8_t *data, size_t len) {
  if (len == 0) return BC_OK;
  if (data == NULL) return BC_ERR_INVALID;
  bc_volatile_zero(data, len);
  return BC_OK;
}

/* bc_constant_time_eq compares two byte slices without early return. */
int bc_constant_time_eq(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len) {
  if (a_len != b_len) return 0;
  if (a_len == 0) return 1;
  if (a == NULL || b == NULL) return 0;
  volatile uint8_t diff = 0;
  for (size_t i = 0; i < a_len; i++) diff = (uint8_t)(diff | (uint8_t)(a[i] ^ b[i]));
  return diff == 0 ? 1 : 0;
}

int bc_digest(uint32_t kind, const uint8_t *data, size_t len, uint8_t *out, size_t out_len) {
  if (out == NULL || (len != 0 && data == NULL)) return BC_ERR_INVALID;
  const uint8_t *src = len == 0 ? (const uint8_t *)"" : data;
  if (kind == BC_DIGEST_SHA256) {
    if (out_len != 32) return BC_ERR_INVALID;
  } else if (kind == BC_DIGEST_SHA512) {
    if (out_len != 64) return BC_ERR_INVALID;
  } else if (kind == BC_DIGEST_SHA1) {
    if (out_len != 20) return BC_ERR_INVALID;
  } else {
    return BC_ERR_INVALID;
  }
  return bc_host_digest(kind, src, len, out, out_len);
}

/* -------------------------------------------------------------------------
 * Streaming SHA-256 (buffered and finalized through WebCrypto SHA-256)
 * ------------------------------------------------------------------------- */
struct bc_sha256_ctx {
  uint8_t *buf;
  size_t len;
  size_t cap;
};

struct bc_sha256_ctx *bc_sha256_new(void) {
  if (bc_host_backend_for(BC_CAP_SHA256) == BC_BACKEND_NONE) return NULL;
  struct bc_sha256_ctx *ctx = (struct bc_sha256_ctx *)bc_alloc(sizeof *ctx, _Alignof(struct bc_sha256_ctx));
  if (ctx == NULL) return NULL;
  ctx->buf = NULL;
  ctx->len = 0;
  ctx->cap = 0;
  return ctx;
}

int bc_sha256_update(struct bc_sha256_ctx *ctx, const uint8_t *data, size_t len) {
  if (ctx == NULL || (len != 0 && data == NULL)) return BC_ERR_INVALID;
  if (len == 0) return BC_OK;
  if (len > SIZE_MAX - ctx->len) return BC_ERR_INVALID;
  size_t need = ctx->len + len;
  if (need > ctx->cap) {
    size_t next_cap = ctx->cap == 0 ? 64 : ctx->cap;
    while (next_cap < need) {
      if (next_cap > SIZE_MAX / 2) {
        next_cap = need;
        break;
      }
      next_cap *= 2;
    }
    uint8_t *next = (uint8_t *)bc_alloc(next_cap, 1);
    if (next == NULL) return BC_ERR_FAILED;
    if (ctx->buf != NULL) {
      if (ctx->len > 0) memcpy(next, ctx->buf, ctx->len);
      bc_volatile_zero(ctx->buf, ctx->cap);
      bc_free(ctx->buf, ctx->cap);
    }
    ctx->buf = next;
    ctx->cap = next_cap;
  }
  memcpy(ctx->buf + ctx->len, data, len);
  ctx->len = need;
  return BC_OK;
}

struct bc_sha256_ctx *bc_sha256_clone(const struct bc_sha256_ctx *ctx) {
  if (ctx == NULL) return NULL;
  struct bc_sha256_ctx *copy = (struct bc_sha256_ctx *)bc_alloc(sizeof *copy, _Alignof(struct bc_sha256_ctx));
  if (copy == NULL) return NULL;
  copy->buf = NULL;
  copy->len = 0;
  copy->cap = 0;
  if (ctx->len > 0) {
    uint8_t *buf = (uint8_t *)bc_alloc(ctx->len, 1);
    if (buf == NULL) {
      bc_free(copy, sizeof *copy);
      return NULL;
    }
    memcpy(buf, ctx->buf, ctx->len);
    copy->buf = buf;
    copy->len = ctx->len;
    copy->cap = ctx->len;
  }
  return copy;
}

int bc_sha256_final(struct bc_sha256_ctx *ctx, uint8_t *out, size_t out_len) {
  if (ctx == NULL || out == NULL || out_len != SHA256_SIZE) return BC_ERR_INVALID;
  const uint8_t *src = ctx->len == 0 ? (const uint8_t *)"" : ctx->buf;
  return bc_host_digest(BC_DIGEST_SHA256, src, ctx->len, out, out_len);
}

void bc_sha256_free(struct bc_sha256_ctx *ctx) {
  if (ctx == NULL) return;
  if (ctx->buf != NULL) {
    bc_volatile_zero(ctx->buf, ctx->cap);
    bc_free(ctx->buf, ctx->cap);
  }
  bc_volatile_zero((uint8_t *)ctx, sizeof *ctx);
  bc_free(ctx, sizeof *ctx);
}

/* Value-typed SHA-256 state layout on WASM:
 *   state[0] = BC_BACKEND_WEBCRYPTO (5)
 *   state[1] = 0 (inline bytes in state[8..256]) or 1 (immutable rope tail ptr)
 *   state[4..8] = uint32_t length (inline) or struct bc_sha256_node * (rope)
 *
 * Inline mode handles up to 248 bytes with zero allocation and pure value
 * semantics. Inputs exceeding 248 bytes allocate immutable linked nodes so
 * cloning the 256-byte state stays sound; because sha256_state_* has no free
 * entrypoint, callers streaming large inputs should prefer Sha256.new().
 */
struct bc_sha256_node {
  struct bc_sha256_node *prev;
  size_t len;
  size_t total;
  uint8_t data[];
};

static uint32_t load_u32_le(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void store_u32_le(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)v;
  p[1] = (uint8_t)(v >> 8);
  p[2] = (uint8_t)(v >> 16);
  p[3] = (uint8_t)(v >> 24);
}

static struct bc_sha256_node *sha256_node_new(struct bc_sha256_node *prev, const uint8_t *data, size_t len) {
  size_t base = prev == NULL ? 0 : prev->total;
  if (len > SIZE_MAX - base || len > SIZE_MAX - sizeof(struct bc_sha256_node)) return NULL;
  size_t alloc_size = sizeof(struct bc_sha256_node) + len;
  struct bc_sha256_node *node = (struct bc_sha256_node *)bc_alloc(alloc_size, _Alignof(struct bc_sha256_node));
  if (node == NULL) return NULL;
  node->prev = prev;
  node->len = len;
  node->total = base + len;
  if (len > 0) memcpy(node->data, data, len);
  return node;
}

int bc_sha256_state_init(uint8_t *state, size_t state_len) {
  if (state == NULL || state_len != SHA256_STATE_BYTES) return BC_ERR_INVALID;
  if (bc_host_backend_for(BC_CAP_SHA256) == BC_BACKEND_NONE) return BC_ERR_UNAVAILABLE;
  memset(state, 0, state_len);
  state[0] = BC_BACKEND_WEBCRYPTO;
  return BC_OK;
}

int bc_sha256_state_update(uint8_t *state, size_t state_len, const uint8_t *data, size_t len) {
  if (state == NULL || (len != 0 && data == NULL) || state_len != SHA256_STATE_BYTES || state[0] != BC_BACKEND_WEBCRYPTO)
    return BC_ERR_INVALID;
  if (len == 0) return BC_OK;

  if (state[1] == 0) {
    uint32_t cur = load_u32_le(state + 4);
    if (cur <= SHA256_STATE_INLINE_CAP && len <= SHA256_STATE_INLINE_CAP - cur) {
      memcpy(state + SHA256_STATE_HEADER + cur, data, len);
      store_u32_le(state + 4, cur + (uint32_t)len);
      return BC_OK;
    }
    struct bc_sha256_node *head = cur > 0 ? sha256_node_new(NULL, state + SHA256_STATE_HEADER, cur) : NULL;
    if (cur > 0 && head == NULL) return BC_ERR_FAILED;
    struct bc_sha256_node *tail = sha256_node_new(head, data, len);
    if (tail == NULL) return BC_ERR_FAILED;
    memset(state + SHA256_STATE_HEADER, 0, SHA256_STATE_INLINE_CAP);
    state[1] = 1;
    store_u32_le(state + 4, (uint32_t)(uintptr_t)tail);
    return BC_OK;
  }

  struct bc_sha256_node *prev = (struct bc_sha256_node *)(uintptr_t)load_u32_le(state + 4);
  struct bc_sha256_node *tail = sha256_node_new(prev, data, len);
  if (tail == NULL) return BC_ERR_FAILED;
  store_u32_le(state + 4, (uint32_t)(uintptr_t)tail);
  return BC_OK;
}

int bc_sha256_state_sum(const uint8_t *state, size_t state_len, uint8_t *out, size_t out_len) {
  if (state == NULL || out == NULL || state_len != SHA256_STATE_BYTES || out_len != SHA256_SIZE ||
      state[0] != BC_BACKEND_WEBCRYPTO) {
    return BC_ERR_INVALID;
  }
  if (state[1] == 0) {
    uint32_t cur = load_u32_le(state + 4);
    if (cur > SHA256_STATE_INLINE_CAP) return BC_ERR_INVALID;
    const uint8_t *src = cur == 0 ? (const uint8_t *)"" : state + SHA256_STATE_HEADER;
    return bc_host_digest(BC_DIGEST_SHA256, src, cur, out, out_len);
  }

  const struct bc_sha256_node *tail = (const struct bc_sha256_node *)(uintptr_t)load_u32_le(state + 4);
  if (tail == NULL) return BC_ERR_INVALID;
  size_t total = tail->total;
  uint8_t *flat = (uint8_t *)bc_alloc(total, 1);
  if (flat == NULL) return BC_ERR_FAILED;
  size_t pos = total;
  for (const struct bc_sha256_node *n = tail; n != NULL; n = n->prev) {
    pos -= n->len;
    if (n->len > 0) memcpy(flat + pos, n->data, n->len);
  }
  int rc = bc_host_digest(BC_DIGEST_SHA256, flat, total, out, out_len);
  bc_volatile_zero(flat, total);
  bc_free(flat, total);
  return rc;
}

/* -------------------------------------------------------------------------
 * BLAKE3 1.8.9 (runs directly in WASM, zero JS calls)
 * ------------------------------------------------------------------------- */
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
  size_t cleanse_len = len <= BLAKE3_CHUNK_LEN ? offsetof(blake3_hasher, cv_stack) : sizeof hasher;
  bc_volatile_zero((uint8_t *)&hasher, cleanse_len);
  return BC_OK;
}

/* -------------------------------------------------------------------------
 * WebCrypto-backed MAC, KDF, asymmetric keys, and AES-256-GCM
 * ------------------------------------------------------------------------- */
int bc_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data, size_t len, uint8_t *out, size_t out_len) {
  if (key == NULL || out == NULL || (len != 0 && data == NULL) || key_len == 0 || key_len > INT_MAX ||
      out_len != SHA256_SIZE)
    return BC_ERR_INVALID;
  const uint8_t *src = len == 0 ? (const uint8_t *)"" : data;
  return bc_host_hmac_sha256(key, key_len, src, len, out, out_len);
}

int bc_hkdf_sha256(const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len, const uint8_t *info,
                   size_t info_len, uint8_t *out, size_t out_len) {
  if (ikm == NULL || out == NULL || (salt_len != 0 && salt == NULL) || (info_len != 0 && info == NULL) || ikm_len == 0 ||
      ikm_len > INT_MAX || salt_len > INT_MAX || info_len > 1024 || out_len == 0 || out_len > 255 * SHA256_SIZE) {
    return BC_ERR_INVALID;
  }
  const uint8_t *sp = salt_len == 0 ? (const uint8_t *)"" : salt;
  const uint8_t *ip = info_len == 0 ? (const uint8_t *)"" : info;
  return bc_host_hkdf_sha256(sp, salt_len, ikm, ikm_len, ip, info_len, out, out_len);
}

int bc_ed25519_public(const uint8_t *seed, size_t seed_len, uint8_t *out, size_t out_len) {
  if (seed == NULL || out == NULL || seed_len != KEY_SIZE || out_len != KEY_SIZE) return BC_ERR_INVALID;
  return bc_host_ed25519_public(seed, seed_len, out, out_len);
}

int bc_ed25519_sign(const uint8_t *seed, size_t seed_len, const uint8_t *msg, size_t msg_len, uint8_t *out, size_t out_len) {
  if (seed == NULL || out == NULL || (msg_len != 0 && msg == NULL) || seed_len != KEY_SIZE || out_len != SIGNATURE_SIZE)
    return BC_ERR_INVALID;
  const uint8_t *m = msg_len == 0 ? (const uint8_t *)"" : msg;
  return bc_host_ed25519_sign(seed, seed_len, m, msg_len, out, out_len);
}

int bc_ed25519_verify(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len, const uint8_t *sig,
                      size_t sig_len) {
  if (key == NULL || sig == NULL || (msg_len != 0 && msg == NULL) || key_len != KEY_SIZE || sig_len != SIGNATURE_SIZE)
    return BC_ERR_INVALID;
  const uint8_t *m = msg_len == 0 ? (const uint8_t *)"" : msg;
  return bc_host_ed25519_verify(key, key_len, m, msg_len, sig, sig_len);
}

int bc_x25519_public(const uint8_t *key, size_t key_len, uint8_t *out, size_t out_len) {
  if (key == NULL || out == NULL || key_len != KEY_SIZE || out_len != KEY_SIZE) return BC_ERR_INVALID;
  return bc_host_x25519_public(key, key_len, out, out_len);
}

int bc_x25519_shared(const uint8_t *key, size_t key_len, const uint8_t *peer, size_t peer_len, uint8_t *out, size_t out_len) {
  if (key == NULL || peer == NULL || out == NULL || key_len != KEY_SIZE || peer_len != KEY_SIZE || out_len != KEY_SIZE)
    return BC_ERR_INVALID;
  return bc_host_x25519_shared(key, key_len, peer, peer_len, out, out_len);
}

int bc_aead_seal(uint32_t kind, const uint8_t *key, size_t key_len, const uint8_t *nonce, size_t nonce_len, const uint8_t *ad,
                 size_t ad_len, const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len) {
  if (kind != BC_AEAD_AES256_GCM) {
    if (kind == BC_AEAD_CHACHA20_POLY1305 || kind == BC_AEAD_XCHACHA20_POLY1305) return BC_ERR_UNAVAILABLE;
    return BC_ERR_INVALID;
  }
  if (key == NULL || nonce == NULL || out == NULL || (ad_len != 0 && ad == NULL) || (in_len != 0 && in == NULL) ||
      key_len != KEY_SIZE || nonce_len != NONCE_SIZE || ad_len > INT_MAX || in_len > INT_MAX - TAG_SIZE ||
      out_len != in_len + TAG_SIZE) {
    return BC_ERR_INVALID;
  }
  const uint8_t *adp = ad_len == 0 ? (const uint8_t *)"" : ad;
  const uint8_t *inp = in_len == 0 ? (const uint8_t *)"" : in;
  return bc_host_aead_seal(kind, key, key_len, nonce, nonce_len, adp, ad_len, inp, in_len, out, out_len);
}

int bc_aead_open(uint32_t kind, const uint8_t *key, size_t key_len, const uint8_t *nonce, size_t nonce_len, const uint8_t *ad,
                 size_t ad_len, const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len) {
  if (kind != BC_AEAD_AES256_GCM) {
    if (kind == BC_AEAD_CHACHA20_POLY1305 || kind == BC_AEAD_XCHACHA20_POLY1305) return BC_ERR_UNAVAILABLE;
    return BC_ERR_INVALID;
  }
  if (key == NULL || nonce == NULL || in == NULL || (ad_len != 0 && ad == NULL) || (out_len != 0 && out == NULL) ||
      key_len != KEY_SIZE || nonce_len != NONCE_SIZE || ad_len > INT_MAX || in_len > INT_MAX || in_len < TAG_SIZE ||
      out_len != in_len - TAG_SIZE) {
    return BC_ERR_INVALID;
  }
  const uint8_t *adp = ad_len == 0 ? (const uint8_t *)"" : ad;
  uint8_t none = 0;
  uint8_t *outp = out_len == 0 ? &none : out;
  return bc_host_aead_open(kind, key, key_len, nonce, nonce_len, adp, ad_len, in, in_len, outp, out_len);
}

/* -------------------------------------------------------------------------
 * Capabilities unavailable in WebCrypto
 * ------------------------------------------------------------------------- */
int bc_scrypt(const uint8_t *password, size_t password_len, const uint8_t *salt, size_t salt_len, uint32_t log_n, uint32_t r,
              uint32_t p, uint8_t *out, size_t out_len) {
  (void)password, (void)password_len, (void)salt, (void)salt_len, (void)log_n, (void)r, (void)p, (void)out, (void)out_len;
  return BC_ERR_UNAVAILABLE;
}

int bc_ed25519_to_x25519(const uint8_t *key, size_t key_len, uint8_t *out, size_t out_len) {
  (void)key, (void)key_len, (void)out, (void)out_len;
  return BC_ERR_UNAVAILABLE;
}

int bc_hchacha20(const uint8_t *key, size_t key_len, const uint8_t *nonce, size_t nonce_len, uint8_t *out, size_t out_len) {
  (void)key, (void)key_len, (void)nonce, (void)nonce_len, (void)out, (void)out_len;
  return BC_ERR_UNAVAILABLE;
}

int bc_aes256_block(uint32_t encrypt, const uint8_t *key, size_t key_len, uint8_t *block, size_t block_len) {
  (void)encrypt, (void)key, (void)key_len, (void)block, (void)block_len;
  return BC_ERR_UNAVAILABLE;
}

int bc_scalar_random(uint8_t *out, size_t out_len) {
  (void)out, (void)out_len;
  return BC_ERR_UNAVAILABLE;
}

int bc_scalar_check(const uint8_t *in, size_t len) {
  (void)in, (void)len;
  return BC_ERR_UNAVAILABLE;
}

int bc_shamir_split(const uint8_t *secret, size_t secret_len, uint32_t threshold, uint8_t *values, size_t values_len) {
  (void)secret, (void)secret_len, (void)threshold, (void)values, (void)values_len;
  return BC_ERR_UNAVAILABLE;
}

int bc_shamir_recover(const uint8_t *ids, size_t ids_len, const uint8_t *values, size_t values_len, uint8_t *out,
                      size_t out_len) {
  (void)ids, (void)ids_len, (void)values, (void)values_len, (void)out, (void)out_len;
  return BC_ERR_UNAVAILABLE;
}

/* TLS stubs. */
void *bc_tls_client_new(const uint8_t *roots, size_t roots_len) {
  (void)roots, (void)roots_len;
  return NULL;
}
void *bc_tls_server_new(const uint8_t *chain, size_t chain_len, const uint8_t *key, size_t key_len) {
  (void)chain, (void)chain_len, (void)key, (void)key_len;
  return NULL;
}
void bc_tls_context_free(void *context) { (void)context; }
void *bc_tls_connection_new(void *context, const uint8_t *name, size_t name_len) {
  (void)context, (void)name, (void)name_len;
  return NULL;
}
void bc_tls_connection_free(void *connection) { (void)connection; }
int bc_tls_handshake(void *connection) {
  (void)connection;
  return BC_ERR_UNAVAILABLE;
}
int bc_tls_version(void *connection) {
  (void)connection;
  return BC_ERR_UNAVAILABLE;
}
int bc_tls_feed(void *connection, const uint8_t *data, size_t len) {
  (void)connection, (void)data, (void)len;
  return BC_ERR_UNAVAILABLE;
}
uint64_t bc_tls_pending(void *connection) {
  (void)connection;
  return 0;
}
int bc_tls_drain(void *connection, uint8_t *out, size_t out_len) {
  (void)connection, (void)out, (void)out_len;
  return BC_ERR_UNAVAILABLE;
}
int bc_tls_write(void *connection, const uint8_t *data, size_t len) {
  (void)connection, (void)data, (void)len;
  return BC_ERR_UNAVAILABLE;
}
int bc_tls_read(void *connection, uint8_t *out, size_t out_len, size_t *read) {
  (void)connection, (void)out, (void)out_len;
  if (read != NULL) *read = 0;
  return BC_ERR_UNAVAILABLE;
}
int bc_tls_shutdown(void *connection) {
  (void)connection;
  return BC_ERR_UNAVAILABLE;
}
int bc_tls_self_signed(const uint8_t *seed, size_t seed_len, const uint8_t *name, size_t name_len, uint32_t days,
                       uint8_t *certificate, size_t certificate_len, size_t *certificate_written, uint8_t *key,
                       size_t key_len, size_t *key_written) {
  (void)seed, (void)seed_len, (void)name, (void)name_len, (void)days;
  (void)certificate, (void)certificate_len, (void)key, (void)key_len;
  if (certificate_written != NULL) *certificate_written = 0;
  if (key_written != NULL) *key_written = 0;
  return BC_ERR_UNAVAILABLE;
}

/* QUIC stubs. */
void *bc_quic_identity_new(const uint8_t *seed, size_t seed_len, const uint8_t *ext, size_t ext_len) {
  (void)seed, (void)seed_len, (void)ext, (void)ext_len;
  return NULL;
}
void bc_quic_identity_free(void *identity) { (void)identity; }
void *bc_quic_new(void *identity, uint32_t mtu, uint32_t validate) {
  (void)identity, (void)mtu, (void)validate;
  return NULL;
}
void bc_quic_free(void *endpoint) { (void)endpoint; }
int bc_quic_feed(void *endpoint, const uint8_t *address, size_t address_len, uint32_t port, const uint8_t *data, size_t len) {
  (void)endpoint, (void)address, (void)address_len, (void)port, (void)data, (void)len;
  return BC_ERR_UNAVAILABLE;
}
int bc_quic_drain(void *endpoint, uint8_t *address, size_t address_len, size_t *address_written, uint32_t *port, uint8_t *out,
                  size_t out_len, size_t *written) {
  (void)endpoint, (void)address, (void)address_len, (void)out, (void)out_len;
  if (address_written != NULL) *address_written = 0;
  if (port != NULL) *port = 0;
  if (written != NULL) *written = 0;
  return BC_ERR_UNAVAILABLE;
}
int bc_quic_tick(void *endpoint) {
  (void)endpoint;
  return BC_ERR_UNAVAILABLE;
}
uint64_t bc_quic_timeout(void *endpoint) {
  (void)endpoint;
  return 0;
}
void *bc_quic_dial(void *endpoint, const uint8_t *address, size_t address_len, uint32_t port, uint64_t idle_ms) {
  (void)endpoint, (void)address, (void)address_len, (void)port, (void)idle_ms;
  return NULL;
}
void *bc_quic_accept(void *endpoint) {
  (void)endpoint;
  return NULL;
}
void bc_quic_release(void *handle) { (void)handle; }
int bc_quic_handshake(void *connection) {
  (void)connection;
  return BC_ERR_UNAVAILABLE;
}
int bc_quic_closed(void *connection) {
  (void)connection;
  return 1;
}
int bc_quic_certificate(void *connection, uint8_t *key, size_t key_len, size_t *key_written, uint8_t *ext, size_t ext_len,
                        size_t *ext_written) {
  (void)connection, (void)key, (void)key_len, (void)ext, (void)ext_len;
  if (key_written != NULL) *key_written = 0;
  if (ext_written != NULL) *ext_written = 0;
  return BC_ERR_UNAVAILABLE;
}
int bc_quic_close(void *connection, uint64_t code, uint32_t force) {
  (void)connection, (void)code, (void)force;
  return BC_ERR_UNAVAILABLE;
}
void *bc_quic_open_stream(void *connection) {
  (void)connection;
  return NULL;
}
void *bc_quic_accept_stream(void *connection) {
  (void)connection;
  return NULL;
}
int bc_quic_write(void *stream, const uint8_t *data, size_t len, size_t *written) {
  (void)stream, (void)data, (void)len;
  if (written != NULL) *written = 0;
  return BC_ERR_UNAVAILABLE;
}
int bc_quic_read(void *stream, uint8_t *out, size_t out_len, size_t *read) {
  (void)stream, (void)out, (void)out_len;
  if (read != NULL) *read = 0;
  return BC_ERR_UNAVAILABLE;
}
int bc_quic_finish(void *stream) {
  (void)stream;
  return BC_ERR_UNAVAILABLE;
}
void bc_quic_reset(void *stream, uint64_t code) {
  (void)stream, (void)code;
}

#else
typedef int bc_wasm_webcrypto_unused;
#endif
