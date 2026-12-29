/* Portable ISO C11 FIPS 203 ML-KEM-768 implementation.
 *
 * Constant-time field arithmetic, compression, and implicit rejection.
 * Compiles with zero OS headers on native targets and wasm32-unknown-unknown.
 */
#include "api.h"
#include "keccak.h"
#include "pq_alloc.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum {
  MLKEM_N = 256,
  MLKEM_Q = 3329,
  MLKEM_K = 3,
  MLKEM_ENC12 = 384,
  MLKEM_ENC10 = 320,
  MLKEM_ENC4 = 128,
  MLKEM_ENC1 = 32,
  MLKEM_SEED_SIZE = 64,
  MLKEM_EK_SIZE = 1184,
  MLKEM_CT_SIZE = 1088,
  MLKEM_SS_SIZE = 32,
  MLKEM_BARRETT_MUL = 5039,
  MLKEM_BARRETT_SHIFT = 24
};

typedef struct {
  uint16_t c[MLKEM_N];
} mlkem_poly;

static const uint16_t mlkem_zetas[128] = {
    1,    1729, 2580, 3289, 2642, 630,  1897, 848,  1062, 1919, 193,  797,  2786, 3260, 569,  1746,
    296,  2447, 1339, 1476, 3046, 56,   2240, 1333, 1426, 2094, 535,  2882, 2393, 2879, 1974, 821,
    289,  331,  3253, 1756, 1197, 2304, 2277, 2055, 650,  1977, 2513, 632,  2865, 33,   1320, 1915,
    2319, 1435, 807,  452,  1438, 2868, 1534, 2402, 2647, 2617, 1481, 648,  2474, 3110, 1227, 910,
    17,   2761, 583,  2649, 1637, 723,  2288, 1100, 1409, 2662, 3281, 233,  756,  2156, 3015, 3050,
    1703, 1651, 2789, 1789, 1847, 952,  1461, 2687, 939,  2308, 2437, 2388, 733,  2337, 268,  641,
    1584, 2298, 2037, 3220, 375,  2549, 2090, 1645, 1063, 319,  2773, 757,  2099, 561,  2466, 2594,
    2804, 1092, 403,  1026, 1143, 2150, 2775, 886,  1722, 1212, 1874, 1029, 2110, 2935, 885,  2154,
};

static const uint16_t mlkem_gammas[128] = {
    17,   3312, 2761, 568,  583,  2746, 2649, 680,  1637, 1692, 723,  2606, 2288, 1041, 1100, 2229,
    1409, 1920, 2662, 667,  3281, 48,   233,  3096, 756,  2573, 2156, 1173, 3015, 314,  3050, 279,
    1703, 1626, 1651, 1678, 2789, 540,  1789, 1540, 1847, 1482, 952,  2377, 1461, 1868, 2687, 642,
    939,  2390, 2308, 1021, 2437, 892,  2388, 941,  733,  2596, 2337, 992,  268,  3061, 641,  2688,
    1584, 1745, 2298, 1031, 2037, 1292, 3220, 109,  375,  2954, 2549, 780,  2090, 1239, 1645, 1684,
    1063, 2266, 319,  3010, 2773, 556,  757,  2572, 2099, 1230, 561,  2768, 2466, 863,  2594, 735,
    2804, 525,  1092, 2237, 403,  2926, 1026, 2303, 1143, 2186, 2150, 1179, 2775, 554,  886,  2443,
    1722, 1607, 1212, 2117, 1874, 1455, 1029, 2300, 2110, 1219, 2935, 394,  885,  2444, 2154, 1175,
};

static inline uint16_t field_reduce_once(uint16_t a) {
  uint16_t x = (uint16_t)(a - MLKEM_Q);
  x = (uint16_t)(x + (uint16_t)((x >> 15) * MLKEM_Q));
  return x;
}

static inline uint16_t field_add(uint16_t a, uint16_t b) { return field_reduce_once((uint16_t)(a + b)); }

static inline uint16_t field_sub(uint16_t a, uint16_t b) { return field_reduce_once((uint16_t)(a - b + MLKEM_Q)); }

static inline uint16_t field_reduce(uint32_t a) {
  uint32_t q_est = (uint32_t)(((uint64_t)a * MLKEM_BARRETT_MUL) >> MLKEM_BARRETT_SHIFT);
  return field_reduce_once((uint16_t)(a - q_est * MLKEM_Q));
}

static inline uint16_t field_mul(uint16_t a, uint16_t b) { return field_reduce((uint32_t)a * (uint32_t)b); }

static inline uint16_t field_mul_sub(uint16_t a, uint16_t b, uint16_t c) {
  return field_reduce((uint32_t)a * (uint32_t)(uint16_t)(b - c + MLKEM_Q));
}

static inline uint16_t field_add_mul(uint16_t a, uint16_t b, uint16_t c, uint16_t d) {
  uint32_t x = (uint32_t)a * (uint32_t)b + (uint32_t)c * (uint32_t)d;
  return field_reduce(x);
}

static inline uint16_t compress_coeff(uint16_t x, uint8_t d) {
  uint32_t dividend = (uint32_t)x << d;
  uint32_t quotient = (uint32_t)(((uint64_t)dividend * MLKEM_BARRETT_MUL) >> MLKEM_BARRETT_SHIFT);
  uint32_t remainder = dividend - quotient * MLKEM_Q;
  quotient += (((uint32_t)(MLKEM_Q / 2) - remainder) >> 31) & 1u;
  quotient += (((uint32_t)(MLKEM_Q + MLKEM_Q / 2) - remainder) >> 31) & 1u;
  uint32_t mask = (1u << d) - 1u;
  return (uint16_t)(quotient & mask);
}

static inline uint16_t decompress_coeff(uint16_t y, uint8_t d) {
  uint32_t dividend = (uint32_t)y * MLKEM_Q;
  uint32_t quotient = dividend >> d;
  quotient += (dividend >> (d - 1u)) & 1u;
  return (uint16_t)quotient;
}

static void poly_add(mlkem_poly *out, const mlkem_poly *a, const mlkem_poly *b) {
  for (size_t i = 0; i < MLKEM_N; i++) out->c[i] = field_add(a->c[i], b->c[i]);
}

static void poly_sub(mlkem_poly *out, const mlkem_poly *a, const mlkem_poly *b) {
  for (size_t i = 0; i < MLKEM_N; i++) out->c[i] = field_sub(a->c[i], b->c[i]);
}

static void ntt_forward(mlkem_poly *f) {
  size_t k = 1;
  for (size_t len = 128; len >= 2; len >>= 1) {
    for (size_t start = 0; start < MLKEM_N; start += 2 * len) {
      uint16_t zeta = mlkem_zetas[k++];
      for (size_t j = 0; j < len; j++) {
        uint16_t t = field_mul(zeta, f->c[start + len + j]);
        f->c[start + len + j] = field_sub(f->c[start + j], t);
        f->c[start + j] = field_add(f->c[start + j], t);
      }
    }
  }
}

static void ntt_inverse(mlkem_poly *f) {
  size_t k = 127;
  for (size_t len = 2; len <= 128; len <<= 1) {
    for (size_t start = 0; start < MLKEM_N; start += 2 * len) {
      uint16_t zeta = mlkem_zetas[k--];
      for (size_t j = 0; j < len; j++) {
        uint16_t t = f->c[start + j];
        f->c[start + j] = field_add(t, f->c[start + len + j]);
        f->c[start + len + j] = field_mul_sub(zeta, f->c[start + len + j], t);
      }
    }
  }
  for (size_t i = 0; i < MLKEM_N; i++) {
    f->c[i] = field_mul(f->c[i], 3303u); /* 128^-1 mod 3329 */
  }
}

static void ntt_mul_acc(mlkem_poly *acc, const mlkem_poly *a, const mlkem_poly *b) {
  for (size_t i = 0; i < MLKEM_N; i += 2) {
    uint16_t a0 = a->c[i], a1 = a->c[i + 1];
    uint16_t b0 = b->c[i], b1 = b->c[i + 1];
    acc->c[i] = field_add(acc->c[i], field_add_mul(a0, b0, field_mul(a1, b1), mlkem_gammas[i >> 1]));
    acc->c[i + 1] = field_add(acc->c[i + 1], field_add_mul(a0, b1, a1, b0));
  }
}

static void sample_ntt(mlkem_poly *out, const uint8_t rho[32], uint8_t ii, uint8_t jj) {
  struct bc_keccak_ctx ctx;
  uint8_t suffix[2] = {ii, jj};
  bc_keccak_init(&ctx, BC_KECCAK_RATE_SHAKE128, BC_KECCAK_DOMAIN_SHAKE);
  bc_keccak_absorb(&ctx, rho, 32);
  bc_keccak_absorb(&ctx, suffix, 2);

  uint8_t buf[BC_KECCAK_RATE_SHAKE128];
  size_t off = sizeof buf;
  size_t j = 0;
  while (j < MLKEM_N) {
    if (off >= sizeof buf) {
      bc_keccak_squeeze(&ctx, buf, sizeof buf);
      off = 0;
    }
    uint16_t d1 = (uint16_t)(((uint16_t)buf[off] | ((uint16_t)buf[off + 1] << 8)) & 0x0fffu);
    uint16_t d2 = (uint16_t)((((uint16_t)buf[off + 1] >> 4) | ((uint16_t)buf[off + 2] << 4)) & 0x0fffu);
    off += 3;
    if (d1 < MLKEM_Q) out->c[j++] = d1;
    if (j < MLKEM_N && d2 < MLKEM_Q) out->c[j++] = d2;
  }
  bc_keccak_clear(&ctx);
}

static void sample_poly_cbd2(mlkem_poly *out, const uint8_t seed[32], uint8_t nonce) {
  struct bc_keccak_ctx ctx;
  uint8_t buf[128];
  bc_keccak_init(&ctx, BC_KECCAK_RATE_SHAKE256, BC_KECCAK_DOMAIN_SHAKE);
  bc_keccak_absorb(&ctx, seed, 32);
  bc_keccak_absorb(&ctx, &nonce, 1);
  bc_keccak_squeeze(&ctx, buf, sizeof buf);
  bc_keccak_clear(&ctx);

  for (size_t i = 0; i < MLKEM_N; i += 2) {
    uint8_t b = buf[i >> 1];
    uint16_t a0 = (uint16_t)((b & 1u) + ((b >> 1) & 1u));
    uint16_t b0 = (uint16_t)(((b >> 2) & 1u) + ((b >> 3) & 1u));
    uint16_t a1 = (uint16_t)(((b >> 4) & 1u) + ((b >> 5) & 1u));
    uint16_t b1 = (uint16_t)(((b >> 6) & 1u) + ((b >> 7) & 1u));
    out->c[i] = field_sub(a0, b0);
    out->c[i + 1] = field_sub(a1, b1);
  }
  bc_volatile_zero(buf, sizeof buf);
}

static void poly_encode12(uint8_t out[MLKEM_ENC12], const mlkem_poly *f) {
  for (size_t i = 0; i < MLKEM_N; i += 2) {
    uint32_t x = (uint32_t)f->c[i] | ((uint32_t)f->c[i + 1] << 12);
    size_t p = (i / 2) * 3;
    out[p] = (uint8_t)x;
    out[p + 1] = (uint8_t)(x >> 8);
    out[p + 2] = (uint8_t)(x >> 16);
  }
}

static int poly_decode12_checked(mlkem_poly *out, const uint8_t in[MLKEM_ENC12]) {
  for (size_t i = 0; i < MLKEM_N; i += 2) {
    size_t p = (i / 2) * 3;
    uint32_t d = (uint32_t)in[p] | ((uint32_t)in[p + 1] << 8) | ((uint32_t)in[p + 2] << 16);
    uint16_t c0 = (uint16_t)(d & 0x0fffu);
    uint16_t c1 = (uint16_t)((d >> 12) & 0x0fffu);
    if (c0 >= MLKEM_Q || c1 >= MLKEM_Q) return BC_ERR_INVALID;
    out->c[i] = c0;
    out->c[i + 1] = c1;
  }
  return BC_OK;
}

static void poly_compress_encode1(uint8_t out[MLKEM_ENC1], const mlkem_poly *f) {
  memset(out, 0, MLKEM_ENC1);
  for (size_t i = 0; i < MLKEM_N; i++) {
    out[i >> 3] |= (uint8_t)(compress_coeff(f->c[i], 1) << (i & 7u));
  }
}

static void poly_decode_decompress1(mlkem_poly *out, const uint8_t in[MLKEM_ENC1]) {
  const uint16_t half_q = (MLKEM_Q + 1) / 2;
  for (size_t i = 0; i < MLKEM_N; i++) {
    uint16_t bit = (uint16_t)((in[i >> 3] >> (i & 7u)) & 1u);
    out->c[i] = (uint16_t)(bit * half_q);
  }
}

static void poly_compress_encode4(uint8_t out[MLKEM_ENC4], const mlkem_poly *f) {
  for (size_t i = 0; i < MLKEM_N; i += 2) {
    uint8_t c0 = (uint8_t)compress_coeff(f->c[i], 4);
    uint8_t c1 = (uint8_t)compress_coeff(f->c[i + 1], 4);
    out[i >> 1] = (uint8_t)(c0 | (c1 << 4));
  }
}

static void poly_decode_decompress4(mlkem_poly *out, const uint8_t in[MLKEM_ENC4]) {
  for (size_t i = 0; i < MLKEM_N; i += 2) {
    uint8_t b = in[i >> 1];
    out->c[i] = decompress_coeff((uint16_t)(b & 0x0fu), 4);
    out->c[i + 1] = decompress_coeff((uint16_t)(b >> 4), 4);
  }
}

static void poly_compress_encode10(uint8_t out[MLKEM_ENC10], const mlkem_poly *f) {
  for (size_t i = 0; i < MLKEM_N; i += 4) {
    uint64_t x = (uint64_t)compress_coeff(f->c[i], 10) | ((uint64_t)compress_coeff(f->c[i + 1], 10) << 10) |
                 ((uint64_t)compress_coeff(f->c[i + 2], 10) << 20) | ((uint64_t)compress_coeff(f->c[i + 3], 10) << 30);
    size_t p = (i / 4) * 5;
    out[p] = (uint8_t)x;
    out[p + 1] = (uint8_t)(x >> 8);
    out[p + 2] = (uint8_t)(x >> 16);
    out[p + 3] = (uint8_t)(x >> 24);
    out[p + 4] = (uint8_t)(x >> 32);
  }
}

static void poly_decode_decompress10(mlkem_poly *out, const uint8_t in[MLKEM_ENC10]) {
  for (size_t i = 0; i < MLKEM_N; i += 4) {
    size_t p = (i / 4) * 5;
    uint64_t x = (uint64_t)in[p] | ((uint64_t)in[p + 1] << 8) | ((uint64_t)in[p + 2] << 16) |
                 ((uint64_t)in[p + 3] << 24) | ((uint64_t)in[p + 4] << 32);
    out->c[i] = decompress_coeff((uint16_t)(x & 0x3ffu), 10);
    out->c[i + 1] = decompress_coeff((uint16_t)((x >> 10) & 0x3ffu), 10);
    out->c[i + 2] = decompress_coeff((uint16_t)((x >> 20) & 0x3ffu), 10);
    out->c[i + 3] = decompress_coeff((uint16_t)((x >> 30) & 0x3ffu), 10);
  }
}

struct mlkem768_pub_ws {
  mlkem_poly s[MLKEM_K];
  mlkem_poly t_i;
  mlkem_poly a_ij;
  uint8_t rho[32];
};

struct mlkem768_enc_ws {
  mlkem_poly t[MLKEM_K];
  mlkem_poly r[MLKEM_K];
  mlkem_poly e_i;
  mlkem_poly a_ij;
  mlkem_poly acc;
  mlkem_poly v;
  mlkem_poly mu;
  uint8_t rho[32];
  uint8_t h_ek[32];
};

struct mlkem768_dec_ws {
  mlkem_poly a[MLKEM_K * MLKEM_K];
  mlkem_poly t[MLKEM_K];
  mlkem_poly s[MLKEM_K];
  mlkem_poly e[MLKEM_K];
  mlkem_poly ur[MLKEM_K];
  mlkem_poly acc;
  mlkem_poly v;
  mlkem_poly mu;
  uint8_t ek[MLKEM_EK_SIZE];
  uint8_t ct_check[MLKEM_CT_SIZE];
  uint8_t rho[32];
  uint8_t h_ek[32];
};

static void mlkem768_derive_key(struct mlkem768_dec_ws *ws, const uint8_t d[32]) {
  uint8_t g_in[33];
  uint8_t g_out[64];
  memcpy(g_in, d, 32);
  g_in[32] = MLKEM_K;
  bc_sha3_512_raw(g_in, sizeof g_in, g_out);
  memcpy(ws->rho, g_out, 32);
  const uint8_t *sigma = g_out + 32;

  for (uint8_t i = 0; i < MLKEM_K; i++) {
    for (uint8_t j = 0; j < MLKEM_K; j++) {
      sample_ntt(&ws->a[i * MLKEM_K + j], ws->rho, j, i);
    }
  }

  uint8_t nonce = 0;
  for (size_t i = 0; i < MLKEM_K; i++) {
    sample_poly_cbd2(&ws->s[i], sigma, nonce++);
    ntt_forward(&ws->s[i]);
  }
  for (size_t i = 0; i < MLKEM_K; i++) {
    sample_poly_cbd2(&ws->e[i], sigma, nonce++);
    ntt_forward(&ws->e[i]);
  }

  for (size_t i = 0; i < MLKEM_K; i++) {
    ws->t[i] = ws->e[i];
    for (size_t j = 0; j < MLKEM_K; j++) {
      ntt_mul_acc(&ws->t[i], &ws->a[i * MLKEM_K + j], &ws->s[j]);
    }
    poly_encode12(ws->ek + i * MLKEM_ENC12, &ws->t[i]);
  }
  memcpy(ws->ek + MLKEM_K * MLKEM_ENC12, ws->rho, 32);
  bc_sha3_256_raw(ws->ek, MLKEM_EK_SIZE, ws->h_ek);

  bc_volatile_zero(g_in, sizeof g_in);
  bc_volatile_zero(g_out, sizeof g_out);
}

static void mlkem768_pke_encrypt_cached(struct mlkem768_dec_ws *ws, const uint8_t m[32], const uint8_t rnd[32],
                                        uint8_t ct[MLKEM_CT_SIZE]) {
  uint8_t nonce = 0;
  for (size_t i = 0; i < MLKEM_K; i++) {
    sample_poly_cbd2(&ws->ur[i], rnd, nonce++);
    ntt_forward(&ws->ur[i]);
  }
  for (size_t i = 0; i < MLKEM_K; i++) {
    sample_poly_cbd2(&ws->e[i], rnd, nonce++);
  }
  sample_poly_cbd2(&ws->v, rnd, nonce++);

  for (size_t i = 0; i < MLKEM_K; i++) {
    memset(&ws->acc, 0, sizeof ws->acc);
    for (size_t j = 0; j < MLKEM_K; j++) {
      ntt_mul_acc(&ws->acc, &ws->a[j * MLKEM_K + i], &ws->ur[j]);
    }
    ntt_inverse(&ws->acc);
    poly_add(&ws->acc, &ws->e[i], &ws->acc);
    poly_compress_encode10(ct + i * MLKEM_ENC10, &ws->acc);
  }

  poly_decode_decompress1(&ws->mu, m);
  memset(&ws->acc, 0, sizeof ws->acc);
  for (size_t i = 0; i < MLKEM_K; i++) {
    ntt_mul_acc(&ws->acc, &ws->t[i], &ws->ur[i]);
  }
  ntt_inverse(&ws->acc);
  poly_add(&ws->v, &ws->v, &ws->acc);
  poly_add(&ws->v, &ws->v, &ws->mu);
  poly_compress_encode4(ct + MLKEM_K * MLKEM_ENC10, &ws->v);
}

int bc_mlkem768_public(const uint8_t *seed, size_t seed_len, uint8_t *ek, size_t ek_len) {
  if (seed == NULL || ek == NULL || seed_len != MLKEM_SEED_SIZE || ek_len != MLKEM_EK_SIZE) return BC_ERR_INVALID;
  struct mlkem768_pub_ws *ws = (struct mlkem768_pub_ws *)bc_pq_alloc(sizeof *ws, _Alignof(struct mlkem768_pub_ws));
  if (ws == NULL) return BC_ERR_FAILED;

  uint8_t g_in[33];
  uint8_t g_out[64];
  memcpy(g_in, seed, 32);
  g_in[32] = MLKEM_K;
  bc_sha3_512_raw(g_in, sizeof g_in, g_out);
  memcpy(ws->rho, g_out, 32);
  const uint8_t *sigma = g_out + 32;

  uint8_t nonce = 0;
  for (size_t i = 0; i < MLKEM_K; i++) {
    sample_poly_cbd2(&ws->s[i], sigma, nonce++);
    ntt_forward(&ws->s[i]);
  }
  for (uint8_t i = 0; i < MLKEM_K; i++) {
    sample_poly_cbd2(&ws->t_i, sigma, nonce++);
    ntt_forward(&ws->t_i);
    for (uint8_t j = 0; j < MLKEM_K; j++) {
      sample_ntt(&ws->a_ij, ws->rho, j, i);
      ntt_mul_acc(&ws->t_i, &ws->a_ij, &ws->s[j]);
    }
    poly_encode12(ek + i * MLKEM_ENC12, &ws->t_i);
  }
  memcpy(ek + MLKEM_K * MLKEM_ENC12, ws->rho, 32);

  bc_volatile_zero(g_in, sizeof g_in);
  bc_volatile_zero(g_out, sizeof g_out);
  bc_pq_free(ws, sizeof *ws);
  return BC_OK;
}

int bc_mlkem768_encapsulate(const uint8_t *ek, size_t ek_len, const uint8_t *m, size_t m_len, uint8_t *ss,
                            size_t ss_len, uint8_t *ct, size_t ct_len) {
  if (ek == NULL || m == NULL || ss == NULL || ct == NULL || ek_len != MLKEM_EK_SIZE || m_len != 32 ||
      ss_len != MLKEM_SS_SIZE || ct_len != MLKEM_CT_SIZE) {
    return BC_ERR_INVALID;
  }
  struct mlkem768_enc_ws *ws = (struct mlkem768_enc_ws *)bc_pq_alloc(sizeof *ws, _Alignof(struct mlkem768_enc_ws));
  if (ws == NULL) return BC_ERR_FAILED;

  for (size_t i = 0; i < MLKEM_K; i++) {
    if (poly_decode12_checked(&ws->t[i], ek + i * MLKEM_ENC12) != BC_OK) {
      bc_pq_free(ws, sizeof *ws);
      bc_volatile_zero(ss, ss_len);
      bc_volatile_zero(ct, ct_len);
      return BC_ERR_INVALID;
    }
  }
  memcpy(ws->rho, ek + MLKEM_K * MLKEM_ENC12, 32);
  bc_sha3_256_raw(ek, MLKEM_EK_SIZE, ws->h_ek);

  uint8_t g_in[64];
  uint8_t g_out[64];
  memcpy(g_in, m, 32);
  memcpy(g_in + 32, ws->h_ek, 32);
  bc_sha3_512_raw(g_in, sizeof g_in, g_out);
  memcpy(ss, g_out, MLKEM_SS_SIZE);
  const uint8_t *rnd = g_out + 32;

  uint8_t nonce = 0;
  for (size_t i = 0; i < MLKEM_K; i++) {
    sample_poly_cbd2(&ws->r[i], rnd, nonce++);
    ntt_forward(&ws->r[i]);
  }
  for (uint8_t i = 0; i < MLKEM_K; i++) {
    sample_poly_cbd2(&ws->e_i, rnd, nonce++);
    memset(&ws->acc, 0, sizeof ws->acc);
    for (uint8_t j = 0; j < MLKEM_K; j++) {
      sample_ntt(&ws->a_ij, ws->rho, i, j);
      ntt_mul_acc(&ws->acc, &ws->a_ij, &ws->r[j]);
    }
    ntt_inverse(&ws->acc);
    poly_add(&ws->acc, &ws->e_i, &ws->acc);
    poly_compress_encode10(ct + i * MLKEM_ENC10, &ws->acc);
  }

  sample_poly_cbd2(&ws->v, rnd, nonce++);
  poly_decode_decompress1(&ws->mu, m);
  memset(&ws->acc, 0, sizeof ws->acc);
  for (size_t i = 0; i < MLKEM_K; i++) {
    ntt_mul_acc(&ws->acc, &ws->t[i], &ws->r[i]);
  }
  ntt_inverse(&ws->acc);
  poly_add(&ws->v, &ws->v, &ws->acc);
  poly_add(&ws->v, &ws->v, &ws->mu);
  poly_compress_encode4(ct + MLKEM_K * MLKEM_ENC10, &ws->v);

  bc_volatile_zero(g_in, sizeof g_in);
  bc_volatile_zero(g_out, sizeof g_out);
  bc_pq_free(ws, sizeof *ws);
  return BC_OK;
}

int bc_mlkem768_decapsulate(const uint8_t *seed, size_t seed_len, const uint8_t *ct, size_t ct_len, uint8_t *ss,
                            size_t ss_len) {
  if (seed == NULL || ct == NULL || ss == NULL || seed_len != MLKEM_SEED_SIZE || ct_len != MLKEM_CT_SIZE ||
      ss_len != MLKEM_SS_SIZE) {
    return BC_ERR_INVALID;
  }
  struct mlkem768_dec_ws *ws = (struct mlkem768_dec_ws *)bc_pq_alloc(sizeof *ws, _Alignof(struct mlkem768_dec_ws));
  if (ws == NULL) return BC_ERR_FAILED;

  mlkem768_derive_key(ws, seed);

  /* K-PKE.Decrypt (FIPS 203 Algorithm 15). */
  for (size_t i = 0; i < MLKEM_K; i++) {
    poly_decode_decompress10(&ws->ur[i], ct + i * MLKEM_ENC10);
    ntt_forward(&ws->ur[i]);
  }
  poly_decode_decompress4(&ws->v, ct + MLKEM_K * MLKEM_ENC10);

  memset(&ws->acc, 0, sizeof ws->acc);
  for (size_t i = 0; i < MLKEM_K; i++) {
    ntt_mul_acc(&ws->acc, &ws->s[i], &ws->ur[i]);
  }
  ntt_inverse(&ws->acc);
  poly_sub(&ws->v, &ws->v, &ws->acc);

  uint8_t m[32];
  poly_compress_encode1(m, &ws->v);

  uint8_t g_in[64];
  uint8_t g_out[64];
  memcpy(g_in, m, 32);
  memcpy(g_in + 32, ws->h_ek, 32);
  bc_sha3_512_raw(g_in, sizeof g_in, g_out);

  /* Implicit rejection key J(z || c). */
  struct bc_keccak_ctx j_ctx;
  uint8_t k_bar[MLKEM_SS_SIZE];
  bc_keccak_init(&j_ctx, BC_KECCAK_RATE_SHAKE256, BC_KECCAK_DOMAIN_SHAKE);
  bc_keccak_absorb(&j_ctx, seed + 32, 32);
  bc_keccak_absorb(&j_ctx, ct, MLKEM_CT_SIZE);
  bc_keccak_squeeze(&j_ctx, k_bar, MLKEM_SS_SIZE);
  bc_keccak_clear(&j_ctx);

  /* Re-encrypt and select K' or K_bar in constant time. */
  mlkem768_pke_encrypt_cached(ws, m, g_out + 32, ws->ct_check);
  uint8_t diff = 0;
  for (size_t i = 0; i < MLKEM_CT_SIZE; i++) diff |= (uint8_t)(ct[i] ^ ws->ct_check[i]);
  uint32_t neq = (uint32_t)diff;
  uint32_t is_neq = (neq | (0u - neq)) >> 31;
  uint8_t mask = (uint8_t)(0u - is_neq);
  for (size_t i = 0; i < MLKEM_SS_SIZE; i++) {
    ss[i] = (uint8_t)((g_out[i] & (uint8_t)~mask) | (k_bar[i] & mask));
  }

  bc_volatile_zero(m, sizeof m);
  bc_volatile_zero(g_in, sizeof g_in);
  bc_volatile_zero(g_out, sizeof g_out);
  bc_volatile_zero(k_bar, sizeof k_bar);
  bc_pq_free(ws, sizeof *ws);
  return BC_OK;
}
