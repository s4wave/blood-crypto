/* Ristretto255 scalar field arithmetic, Shamir secret sharing, and BIGNUM
 * Ed25519->X25519 fallback.
 *
 * Priority 1: libsodium constant-time crypto_core_ristretto255_scalar_*.
 * Priority 3/4: BoringSSL / OpenSSL BIGNUM arithmetic.
 */
#ifndef __wasm__
#include "api.h"

#include <string.h>

enum { FIELD_SIZE = 32 };

/* Group order L = 2^252 + 27742317777372353535851937790883648493, little endian (RFC 9496). */
static const uint8_t order_bytes[FIELD_SIZE] = {0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7,
                                                0xa2, 0xde, 0xf9, 0xde, 0x14, 0,    0,    0,    0,    0,    0,
                                                0,    0,    0,    0,    0,    0,    0,    0,    0,    0x10};

/* Prime p = 2^255 - 19, little endian. */
static const uint8_t prime_bytes[FIELD_SIZE] = {0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                                                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                                                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f};

/* is_reduced_scalar returns 1 iff in < L (little-endian), in constant time. */
static int is_reduced_scalar(const uint8_t *in) {
  int borrow = 0;
  for (int i = 0; i < FIELD_SIZE; i++) {
    int diff = (int)in[i] - (int)order_bytes[i] - borrow;
    borrow = (diff >> 31) & 1;
  }
  return borrow;
}

/* is_zero_scalar returns 1 iff all 32 bytes are zero. */
static int is_zero_scalar(const uint8_t *in) {
  uint8_t acc = 0;
  for (int i = 0; i < FIELD_SIZE; i++) acc |= in[i];
  return acc == 0;
}

static void u64_to_scalar(uint64_t v, uint8_t out[FIELD_SIZE]) {
  memset(out, 0, FIELD_SIZE);
  for (int i = 0; i < 8; i++) out[i] = (uint8_t)(v >> (8 * i));
}

static BN_CTX *bn_ctx_new_any(const struct bc_evp_api *e) {
  return (!e->is_boringssl && e->BN_CTX_secure_new != NULL) ? e->BN_CTX_secure_new() : e->BN_CTX_new();
}

static BIGNUM *bn_new_any(const struct bc_evp_api *e) {
  return (!e->is_boringssl && e->BN_secure_new != NULL) ? e->BN_secure_new() : e->BN_new();
}

static int bn_rand_range_any(const struct bc_evp_api *e, BIGNUM *r, const BIGNUM *range) {
  return (!e->is_boringssl && e->BN_priv_rand_range != NULL) ? e->BN_priv_rand_range(r, range) : e->BN_rand_range(r, range);
}

static BIGNUM *lebin2bn(const struct bc_evp_api *e, const uint8_t *in, BIGNUM *out) {
  uint8_t be[FIELD_SIZE];
  for (int i = 0; i < FIELD_SIZE; i++) be[i] = in[FIELD_SIZE - 1 - i];
  return e->BN_bin2bn(be, FIELD_SIZE, out);
}

static int read_scalar_bn(const struct bc_evp_api *e, const uint8_t *in, const BIGNUM *order, BIGNUM *out) {
  return lebin2bn(e, in, out) != NULL && e->BN_cmp(out, order) < 0;
}

static int write_scalar_bn(const struct bc_evp_api *e, const BIGNUM *in, uint8_t *out) {
  int bits = e->BN_num_bits(in);
  if (bits < 0) return 0;
  size_t n = ((size_t)bits + 7u) / 8u;
  if (n > FIELD_SIZE) return 0;
  uint8_t be[FIELD_SIZE] = {0};
  e->BN_bn2bin(in, be + (FIELD_SIZE - n));
  for (int i = 0; i < FIELD_SIZE; i++) out[i] = be[FIELD_SIZE - 1 - i];
  return 1;
}

int bc_scalar_random(uint8_t *out, size_t out_len) {
  if (out == NULL || out_len != FIELD_SIZE) return BC_ERR_INVALID;
  const struct bc_sodium_api *s = bc_sodium();
  if (s != NULL && s->has_ristretto) {
    do {
      s->crypto_core_ristretto255_scalar_random(out);
    } while (is_zero_scalar(out));
    return BC_OK;
  }

  const struct bc_evp_api *e = bc_evp_any();
  if (e == NULL) return BC_ERR_UNAVAILABLE;
  BIGNUM *order = lebin2bn(e, order_bytes, NULL);
  BIGNUM *scalar = bn_new_any(e);
  int ok = order != NULL && scalar != NULL;
  do {
    ok = ok && bn_rand_range_any(e, scalar, order) == 1;
  } while (ok && e->BN_is_zero(scalar));
  ok = ok && write_scalar_bn(e, scalar, out);
  e->BN_clear_free(scalar);
  e->BN_clear_free(order);
  return ok ? BC_OK : BC_ERR_FAILED;
}

int bc_scalar_check(const uint8_t *in, size_t len) {
  if (bc_sodium() == NULL && bc_evp_any() == NULL) return BC_ERR_UNAVAILABLE;
  if (in == NULL || len != FIELD_SIZE) return BC_ERR_REFUSED;
  return is_reduced_scalar(in) ? BC_OK : BC_ERR_REFUSED;
}

int bc_shamir_split(const uint8_t *secret, size_t secret_len, uint32_t threshold, uint8_t *values, size_t values_len) {
  size_t count = values_len / FIELD_SIZE;
  if (secret == NULL || values == NULL || secret_len != FIELD_SIZE || values_len % FIELD_SIZE != 0 || count <= threshold)
    return BC_ERR_INVALID;

  /* Priority 1: libsodium constant-time ristretto255 scalar field. */
  const struct bc_sodium_api *s = bc_sodium();
  if (s != NULL && s->has_ristretto) {
    if (!is_reduced_scalar(secret)) {
      s->sodium_memzero(values, values_len);
      return BC_ERR_FAILED;
    }
    memset(values, 0, values_len);
    uint8_t coeff[FIELD_SIZE];
    uint8_t id[FIELD_SIZE];
    uint8_t tmp[FIELD_SIZE];
    for (uint64_t degree = (uint64_t)threshold + 1; degree-- > 0;) {
      if (degree == 0) {
        memcpy(coeff, secret, FIELD_SIZE);
      } else {
        s->crypto_core_ristretto255_scalar_random(coeff);
      }
      for (size_t i = 0; i < count; i++) {
        uint8_t *slot = values + i * FIELD_SIZE;
        u64_to_scalar((uint64_t)(i + 1), id);
        s->crypto_core_ristretto255_scalar_mul(tmp, slot, id);
        s->crypto_core_ristretto255_scalar_add(slot, tmp, coeff);
      }
    }
    s->sodium_memzero(coeff, sizeof coeff);
    s->sodium_memzero(tmp, sizeof tmp);
    return BC_OK;
  }

  /* Priority 3/4: BoringSSL / OpenSSL BIGNUM. */
  const struct bc_evp_api *e = bc_evp_any();
  if (e == NULL) return BC_ERR_UNAVAILABLE;
  e->ERR_clear_error();
  BN_CTX *ctx = bn_ctx_new_any(e);
  if (ctx == NULL) return BC_ERR_FAILED;
  e->BN_CTX_start(ctx);
  BIGNUM *order = e->BN_CTX_get(ctx), *coefficient = e->BN_CTX_get(ctx), *id = e->BN_CTX_get(ctx);
  BIGNUM *value = e->BN_CTX_get(ctx);
  int ok = value != NULL && lebin2bn(e, order_bytes, order) != NULL;
  memset(values, 0, values_len);

  for (uint64_t degree = (uint64_t)threshold + 1; ok && degree-- > 0;) {
    ok = degree == 0 ? read_scalar_bn(e, secret, order, coefficient) : bn_rand_range_any(e, coefficient, order) == 1;
    for (size_t i = 0; ok && i < count; i++) {
      uint8_t *slot = values + i * FIELD_SIZE;
      ok = e->BN_set_word(id, (unsigned long)(i + 1)) == 1 && lebin2bn(e, slot, value) != NULL &&
           e->BN_mod_mul(value, value, id, order, ctx) == 1 && e->BN_mod_add(value, value, coefficient, order, ctx) == 1 &&
           write_scalar_bn(e, value, slot);
    }
  }
  if (value != NULL) {
    e->BN_set_word(value, 0);
    e->BN_set_word(coefficient, 0);
  }
  e->BN_CTX_end(ctx);
  e->BN_CTX_free(ctx);
  if (!ok) e->OPENSSL_cleanse(values, values_len);
  return ok ? BC_OK : BC_ERR_FAILED;
}

int bc_shamir_recover(const uint8_t *ids, size_t ids_len, const uint8_t *values, size_t values_len, uint8_t *out,
                      size_t out_len) {
  size_t count = ids_len / FIELD_SIZE;
  if (ids == NULL || values == NULL || out == NULL || count == 0 || ids_len % FIELD_SIZE != 0 || values_len != ids_len ||
      out_len != FIELD_SIZE)
    return BC_ERR_INVALID;

  /* Priority 1: libsodium constant-time ristretto255 scalar field. */
  const struct bc_sodium_api *s = bc_sodium();
  if (s != NULL && s->has_ristretto) {
    uint8_t sum[FIELD_SIZE] = {0};
    uint8_t top[FIELD_SIZE], bottom[FIELD_SIZE], diff[FIELD_SIZE], inv[FIELD_SIZE], term[FIELD_SIZE];
    uint8_t one[FIELD_SIZE];
    u64_to_scalar(1, one);

    int ok = 1;
    for (size_t i = 0; ok && i < count; i++) {
      const uint8_t *own = ids + i * FIELD_SIZE;
      const uint8_t *val = values + i * FIELD_SIZE;
      if (!is_reduced_scalar(own) || is_zero_scalar(own) || !is_reduced_scalar(val)) {
        ok = 0;
        break;
      }
      memcpy(top, val, FIELD_SIZE);
      memcpy(bottom, one, FIELD_SIZE);
      for (size_t j = 0; ok && j < count; j++) {
        if (j == i) continue;
        const uint8_t *other = ids + j * FIELD_SIZE;
        if (!is_reduced_scalar(other)) {
          ok = 0;
          break;
        }
        s->crypto_core_ristretto255_scalar_mul(top, top, other);
        s->crypto_core_ristretto255_scalar_sub(diff, other, own);
        if (is_zero_scalar(diff)) {
          ok = 0;
          break;
        }
        s->crypto_core_ristretto255_scalar_mul(bottom, bottom, diff);
      }
      if (ok) {
        if (s->crypto_core_ristretto255_scalar_invert(inv, bottom) != 0) {
          ok = 0;
          break;
        }
        s->crypto_core_ristretto255_scalar_mul(term, top, inv);
        s->crypto_core_ristretto255_scalar_add(sum, sum, term);
      }
    }
    if (ok) memcpy(out, sum, FIELD_SIZE);
    else s->sodium_memzero(out, out_len);
    s->sodium_memzero(sum, sizeof sum);
    s->sodium_memzero(top, sizeof top);
    s->sodium_memzero(bottom, sizeof bottom);
    s->sodium_memzero(diff, sizeof diff);
    s->sodium_memzero(inv, sizeof inv);
    s->sodium_memzero(term, sizeof term);
    return ok ? BC_OK : BC_ERR_REFUSED;
  }

  /* Priority 3/4: BoringSSL / OpenSSL BIGNUM. */
  const struct bc_evp_api *e = bc_evp_any();
  if (e == NULL) return BC_ERR_UNAVAILABLE;
  e->ERR_clear_error();
  BN_CTX *ctx = bn_ctx_new_any(e);
  if (ctx == NULL) return BC_ERR_FAILED;
  e->BN_CTX_start(ctx);
  BIGNUM *order = e->BN_CTX_get(ctx), *sum = e->BN_CTX_get(ctx), *own = e->BN_CTX_get(ctx), *other = e->BN_CTX_get(ctx);
  BIGNUM *top = e->BN_CTX_get(ctx), *bottom = e->BN_CTX_get(ctx), *term = e->BN_CTX_get(ctx);
  int ok = term != NULL && lebin2bn(e, order_bytes, order) != NULL && e->BN_set_word(sum, 0) == 1;

  for (size_t i = 0; ok && i < count; i++) {
    ok = read_scalar_bn(e, ids + i * FIELD_SIZE, order, own) && !e->BN_is_zero(own) &&
         read_scalar_bn(e, values + i * FIELD_SIZE, order, top) && e->BN_set_word(bottom, 1) == 1;
    for (size_t j = 0; ok && j < count; j++) {
      if (j == i) continue;
      ok = read_scalar_bn(e, ids + j * FIELD_SIZE, order, other) && e->BN_mod_mul(top, top, other, order, ctx) == 1 &&
           e->BN_mod_sub(term, other, own, order, ctx) == 1 && !e->BN_is_zero(term) &&
           e->BN_mod_mul(bottom, bottom, term, order, ctx) == 1;
    }
    ok = ok && e->BN_mod_inverse(bottom, bottom, order, ctx) != NULL && e->BN_mod_mul(term, top, bottom, order, ctx) == 1 &&
         e->BN_mod_add(sum, sum, term, order, ctx) == 1;
  }
  ok = ok && write_scalar_bn(e, sum, out);

  if (term != NULL) {
    e->BN_set_word(sum, 0);
    e->BN_set_word(top, 0);
    e->BN_set_word(term, 0);
  }
  e->BN_CTX_end(ctx);
  e->BN_CTX_free(ctx);
  e->ERR_clear_error();
  if (!ok) e->OPENSSL_cleanse(out, out_len);
  return ok ? BC_OK : BC_ERR_REFUSED;
}

/* bc_ed25519_to_x25519_bn maps Ed25519 public key -> Curve25519 via BIGNUM when libsodium is absent. */
int bc_ed25519_to_x25519_bn(const struct bc_evp_api *e, const uint8_t *key, size_t key_len, uint8_t *out, size_t out_len) {
  if (key_len != FIELD_SIZE || out_len != FIELD_SIZE) return BC_ERR_INVALID;
  uint8_t bytes[FIELD_SIZE];
  memcpy(bytes, key, FIELD_SIZE);
  bytes[FIELD_SIZE - 1] &= 0x7f;

  e->ERR_clear_error();
  BN_CTX *ctx = bn_ctx_new_any(e);
  if (ctx == NULL) return BC_ERR_FAILED;
  e->BN_CTX_start(ctx);
  BIGNUM *p = e->BN_CTX_get(ctx), *y = e->BN_CTX_get(ctx), *one = e->BN_CTX_get(ctx), *y2 = e->BN_CTX_get(ctx);
  BIGNUM *top = e->BN_CTX_get(ctx), *bottom = e->BN_CTX_get(ctx), *d = e->BN_CTX_get(ctx), *half = e->BN_CTX_get(ctx);
  int ok = half != NULL && lebin2bn(e, prime_bytes, p) != NULL && e->BN_set_word(one, 1) == 1 &&
           lebin2bn(e, bytes, y) != NULL && e->BN_nnmod(y, y, p, ctx) == 1;

  ok = ok && e->BN_set_word(d, 121666) == 1 && e->BN_mod_inverse(d, d, p, ctx) != NULL && e->BN_set_word(half, 121665) == 1 &&
       e->BN_mod_mul(d, d, half, p, ctx) == 1 && e->BN_mod_sub(d, p, d, p, ctx) == 1 &&
       e->BN_mod_mul(y2, y, y, p, ctx) == 1 && e->BN_mod_sub(top, y2, one, p, ctx) == 1 &&
       e->BN_mod_mul(bottom, d, y2, p, ctx) == 1 && e->BN_mod_add(bottom, bottom, one, p, ctx) == 1 &&
       e->BN_mod_mul(top, top, bottom, p, ctx) == 1 && e->BN_rshift1(half, p) == 1 &&
       e->BN_mod_exp(d, top, half, p, ctx) == 1 && (e->BN_is_zero(d) || e->BN_is_one(d));

  ok = ok && e->BN_mod_sub(bottom, one, y, p, ctx) == 1 && !e->BN_is_zero(bottom) &&
       e->BN_mod_inverse(bottom, bottom, p, ctx) != NULL && e->BN_mod_add(top, one, y, p, ctx) == 1 &&
       e->BN_mod_mul(top, top, bottom, p, ctx) == 1 && write_scalar_bn(e, top, out);

  e->BN_CTX_end(ctx);
  e->BN_CTX_free(ctx);
  e->ERR_clear_error();
  e->OPENSSL_cleanse(bytes, sizeof bytes);
  if (!ok) e->OPENSSL_cleanse(out, out_len);
  return ok ? BC_OK : BC_ERR_REFUSED;
}
#else
typedef int bc_native_field_unused;
#endif
