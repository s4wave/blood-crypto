/* Portable ISO C11 FIPS 203 ML-KEM-768 implementation.
 *
 * Constant-time signed 16-bit Montgomery NTT, fused polyvec multiply-accumulate,
 * SWAR CBD2 sampling, 4-way batched Keccak sampling, and implicit rejection.
 * Compiles with zero OS headers on native targets and wasm32-unknown-unknown.
 */
#include "api.h"
#include "keccak.h"
#include "pq_alloc.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if defined(__x86_64__) && !defined(__wasm__) && !defined(_WIN32) && (defined(__clang__) || defined(__GNUC__))
#define BC_MLKEM_X86_AVX2 1
#include <immintrin.h>
#else
#define BC_MLKEM_X86_AVX2 0
#endif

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
  MLKEM_QINV = 62209,       /* -3327 mod 2^16 = q^-1 mod 2^16 */
  MLKEM_MONT_R2 = 1353,     /* 2^32 mod 3329 */
  MLKEM_INV128_R2 = 1441    /* 128^-1 * 2^32 mod 3329 */
};

typedef struct {
  int16_t c[MLKEM_N];
} mlkem_poly;

/* zeta^BitRev7(k) * 2^16 mod 3329 in centered [-1664, 1664]. */
static const int16_t mlkem_zetas[128] = {
    -1044, -758,  -359,  -1517, 1493,  1422,  287,   202,   -171,  622,   1577,  182,   962,   -1202, -1474, 1468,
    573,   -1325, 264,   383,   -829,  1458,  -1602, -130,  -681,  1017,  732,   608,   -1542, 411,   -205,  -1571,
    1223,  652,   -552,  1015,  -1293, 1491,  -282,  -1544, 516,   -8,    -320,  -666,  -1618, -1162, 126,   1469,
    -853,  -90,   -271,  830,   107,   -1421, -247,  -951,  -398,  961,   -1508, -725,  448,   -1065, 677,   -1275,
    -1103, 430,   555,   843,   -1251, 871,   1550,  105,   422,   587,   177,   -235,  -291,  -460,  1574,  1653,
    -246,  778,   1159,  -147,  -777,  1483,  -602,  1119,  -1590, 644,   -872,  349,   418,   329,   -156,  -75,
    817,   1097,  603,   610,   1322,  -1285, -1465, 384,   -1215, -136,  1218,  -1335, -874,  220,   -1187, -1659,
    -1185, -1530, -1278, 794,   -1510, -854,  -870,  478,   -108,  -308,  996,   991,   958,   -1460, 1522,  1628,
};

static inline int16_t montgomery_reduce(int32_t a) {
  int16_t t = (int16_t)((uint16_t)((uint32_t)a * (uint32_t)MLKEM_QINV));
  return (int16_t)((uint32_t)(a - (int32_t)t * MLKEM_Q) >> 16);
}

static inline int16_t fqmul(int16_t a, int16_t b) { return montgomery_reduce((int32_t)a * (int32_t)b); }

/* Exact centered Barrett reduction into [-1664, 1664] for all int16_t without signed shift UB. */
static inline int16_t barrett_reduce(int16_t a) {
  int32_t t = (int32_t)((uint32_t)((int32_t)a * 20159 + (1 << 25) + (16 << 26)) >> 26) - 16;
  return (int16_t)(a - t * MLKEM_Q);
}

/* Map any int16_t to canonical [0, 3328] in constant time. */
static inline uint16_t to_canonical(int16_t a) {
  int16_t r = barrett_reduce(a);
  uint16_t neg = (uint16_t)r >> 15;
  return (uint16_t)((uint16_t)r + (uint16_t)(neg * MLKEM_Q));
}

static inline uint16_t compress_d1(uint16_t x) { return (uint16_t)(((((uint32_t)x << 1) + 1665u) * 80635u) >> 28) & 1u; }

static inline uint16_t compress_d4(uint16_t x) {
  return (uint16_t)(((((uint32_t)x << 4) + 1664u) * 40318u) >> 27) & 15u;
}

static inline uint16_t compress_d10(uint16_t x) {
  return (uint16_t)(((((uint64_t)x << 10) + 1665u) * 1290167u) >> 32) & 1023u;
}

static inline int16_t decompress_coeff(uint16_t y, uint8_t d) {
  uint32_t dividend = (uint32_t)y * MLKEM_Q;
  uint32_t quotient = dividend >> d;
  quotient += (dividend >> (d - 1u)) & 1u;
  return (int16_t)quotient;
}

static void poly_add(mlkem_poly *out, const mlkem_poly *a, const mlkem_poly *b) {
  for (size_t i = 0; i < MLKEM_N; i++) out->c[i] = (int16_t)(a->c[i] + b->c[i]);
}

static void poly_sub(mlkem_poly *out, const mlkem_poly *a, const mlkem_poly *b) {
  for (size_t i = 0; i < MLKEM_N; i++) out->c[i] = (int16_t)(a->c[i] - b->c[i]);
}

static void ntt_forward_portable(mlkem_poly *f) {
  size_t k = 1;
  for (size_t len = 128; len >= 2; len >>= 1) {
    for (size_t start = 0; start < MLKEM_N; start += 2 * len) {
      int16_t zeta = mlkem_zetas[k++];
      for (size_t j = start; j < start + len; j++) {
        int16_t t = fqmul(zeta, f->c[j + len]);
        f->c[j + len] = (int16_t)(f->c[j] - t);
        f->c[j] = (int16_t)(f->c[j] + t);
      }
    }
  }
  for (size_t i = 0; i < MLKEM_N; i++) f->c[i] = barrett_reduce(f->c[i]);
}

static void ntt_inverse_portable(mlkem_poly *f) {
  size_t k = 127;
  for (size_t len = 2; len <= 128; len <<= 1) {
    for (size_t start = 0; start < MLKEM_N; start += 2 * len) {
      int16_t zeta = mlkem_zetas[k--];
      for (size_t j = start; j < start + len; j++) {
        int16_t t = f->c[j];
        f->c[j] = barrett_reduce((int16_t)(t + f->c[j + len]));
        f->c[j + len] = fqmul(zeta, (int16_t)(f->c[j + len] - t));
      }
    }
  }
  for (size_t i = 0; i < MLKEM_N; i++) f->c[i] = fqmul(f->c[i], MLKEM_INV128_R2);
}

/* Fused 3-term inner product in NTT domain; output carries Montgomery factor R^-1. */
static void ntt_inner3_portable(mlkem_poly *out, const mlkem_poly *a0, const mlkem_poly *a1, const mlkem_poly *a2,
                                const mlkem_poly *b0, const mlkem_poly *b1, const mlkem_poly *b2) {
  for (size_t i = 0; i < MLKEM_N / 4; i++) {
    int16_t g = mlkem_zetas[64 + i];
    size_t p = 4 * i;
    int32_t s0 = (int32_t)a0->c[p] * b0->c[p] + (int32_t)fqmul(a0->c[p + 1], b0->c[p + 1]) * g +
                 (int32_t)a1->c[p] * b1->c[p] + (int32_t)fqmul(a1->c[p + 1], b1->c[p + 1]) * g +
                 (int32_t)a2->c[p] * b2->c[p] + (int32_t)fqmul(a2->c[p + 1], b2->c[p + 1]) * g;
    int32_t s1 = (int32_t)a0->c[p] * b0->c[p + 1] + (int32_t)a0->c[p + 1] * b0->c[p] +
                 (int32_t)a1->c[p] * b1->c[p + 1] + (int32_t)a1->c[p + 1] * b1->c[p] +
                 (int32_t)a2->c[p] * b2->c[p + 1] + (int32_t)a2->c[p + 1] * b2->c[p];
    out->c[p] = montgomery_reduce(s0);
    out->c[p + 1] = montgomery_reduce(s1);

    int16_t ng = (int16_t)-g;
    int32_t s2 = (int32_t)a0->c[p + 2] * b0->c[p + 2] + (int32_t)fqmul(a0->c[p + 3], b0->c[p + 3]) * ng +
                 (int32_t)a1->c[p + 2] * b1->c[p + 2] + (int32_t)fqmul(a1->c[p + 3], b1->c[p + 3]) * ng +
                 (int32_t)a2->c[p + 2] * b2->c[p + 2] + (int32_t)fqmul(a2->c[p + 3], b2->c[p + 3]) * ng;
    int32_t s3 = (int32_t)a0->c[p + 2] * b0->c[p + 3] + (int32_t)a0->c[p + 3] * b0->c[p + 2] +
                 (int32_t)a1->c[p + 2] * b1->c[p + 3] + (int32_t)a1->c[p + 3] * b1->c[p + 2] +
                 (int32_t)a2->c[p + 2] * b2->c[p + 3] + (int32_t)a2->c[p + 3] * b2->c[p + 2];
    out->c[p + 2] = montgomery_reduce(s2);
    out->c[p + 3] = montgomery_reduce(s3);
  }
}

#if BC_MLKEM_X86_AVX2
__attribute__((target("avx2")))
static inline __m256i mlkem_fqmul_avx2(__m256i a, __m256i b, __m256i vq, __m256i vqinv) {
  __m256i lo = _mm256_mullo_epi16(a, b);
  __m256i hi = _mm256_mulhi_epi16(a, b);
  __m256i t = _mm256_mullo_epi16(lo, vqinv);
  __m256i u = _mm256_mulhi_epi16(t, vq);
  return _mm256_sub_epi16(hi, u);
}

__attribute__((target("avx2")))
static inline __m256i mlkem_barrett_avx2(__m256i a, __m256i vq, __m256i vbarrett, __m256i vhalf) {
  __m256i t = _mm256_mulhi_epi16(a, vbarrett);
  t = _mm256_add_epi16(t, vhalf);
  t = _mm256_srai_epi16(t, 10);
  return _mm256_sub_epi16(a, _mm256_mullo_epi16(t, vq));
}

__attribute__((target("avx2")))
static void ntt_forward_avx2(mlkem_poly *f) {
  const __m256i vq = _mm256_set1_epi16(MLKEM_Q);
  const __m256i vqinv = _mm256_set1_epi16((int16_t)-3327);
  const __m256i vbarrett = _mm256_set1_epi16(20159);
  const __m256i vhalf = _mm256_set1_epi16(1 << 9);
  size_t k = 1;

  for (size_t len = 128; len >= 16; len >>= 1) {
    for (size_t start = 0; start < MLKEM_N; start += 2 * len) {
      __m256i vz = _mm256_set1_epi16(mlkem_zetas[k++]);
      for (size_t j = start; j < start + len; j += 16) {
        __m256i u = _mm256_loadu_si256((const __m256i *)(f->c + j));
        __m256i v = _mm256_loadu_si256((const __m256i *)(f->c + j + len));
        __m256i t = mlkem_fqmul_avx2(vz, v, vq, vqinv);
        _mm256_storeu_si256((__m256i *)(f->c + j), _mm256_add_epi16(u, t));
        _mm256_storeu_si256((__m256i *)(f->c + j + len), _mm256_sub_epi16(u, t));
      }
    }
  }

  /* len = 8: 16 butterflies in two 16-coeff vectors via 128-bit lane permutes. */
  for (size_t start = 0; start < MLKEM_N; start += 32) {
    int16_t z0 = mlkem_zetas[k++];
    int16_t z1 = mlkem_zetas[k++];
    __m256i vz = _mm256_setr_epi16(z0, z0, z0, z0, z0, z0, z0, z0, z1, z1, z1, z1, z1, z1, z1, z1);
    __m256i x0 = _mm256_loadu_si256((const __m256i *)(f->c + start));
    __m256i x1 = _mm256_loadu_si256((const __m256i *)(f->c + start + 16));
    __m256i u = _mm256_permute2x128_si256(x0, x1, 0x20);
    __m256i v = _mm256_permute2x128_si256(x0, x1, 0x31);
    __m256i t = mlkem_fqmul_avx2(vz, v, vq, vqinv);
    __m256i u2 = _mm256_add_epi16(u, t);
    __m256i v2 = _mm256_sub_epi16(u, t);
    _mm256_storeu_si256((__m256i *)(f->c + start), _mm256_permute2x128_si256(u2, v2, 0x20));
    _mm256_storeu_si256((__m256i *)(f->c + start + 16), _mm256_permute2x128_si256(u2, v2, 0x31));
  }

  /* len = 4: 64-bit unpack butterflies. */
  for (size_t start = 0; start < MLKEM_N; start += 32) {
    int16_t z0 = mlkem_zetas[k++];
    int16_t z1 = mlkem_zetas[k++];
    int16_t z2 = mlkem_zetas[k++];
    int16_t z3 = mlkem_zetas[k++];
    __m256i vz = _mm256_setr_epi16(z0, z0, z0, z0, z2, z2, z2, z2, z1, z1, z1, z1, z3, z3, z3, z3);
    __m256i x0 = _mm256_loadu_si256((const __m256i *)(f->c + start));
    __m256i x1 = _mm256_loadu_si256((const __m256i *)(f->c + start + 16));
    __m256i u = _mm256_unpacklo_epi64(x0, x1);
    __m256i v = _mm256_unpackhi_epi64(x0, x1);
    __m256i t = mlkem_fqmul_avx2(vz, v, vq, vqinv);
    __m256i u2 = _mm256_add_epi16(u, t);
    __m256i v2 = _mm256_sub_epi16(u, t);
    _mm256_storeu_si256((__m256i *)(f->c + start), _mm256_unpacklo_epi64(u2, v2));
    _mm256_storeu_si256((__m256i *)(f->c + start + 16), _mm256_unpackhi_epi64(u2, v2));
  }

  /* len = 2 + final Barrett reduction. */
  for (size_t start = 0; start < MLKEM_N; start += 32) {
    int16_t z0 = mlkem_zetas[k++];
    int16_t z1 = mlkem_zetas[k++];
    int16_t z2 = mlkem_zetas[k++];
    int16_t z3 = mlkem_zetas[k++];
    int16_t z4 = mlkem_zetas[k++];
    int16_t z5 = mlkem_zetas[k++];
    int16_t z6 = mlkem_zetas[k++];
    int16_t z7 = mlkem_zetas[k++];
    __m256i vz = _mm256_setr_epi16(z0, z0, z1, z1, z4, z4, z5, z5, z2, z2, z3, z3, z6, z6, z7, z7);
    __m256i x0 = _mm256_loadu_si256((const __m256i *)(f->c + start));
    __m256i x1 = _mm256_loadu_si256((const __m256i *)(f->c + start + 16));
    __m256i u = _mm256_castps_si256(_mm256_shuffle_ps(_mm256_castsi256_ps(x0), _mm256_castsi256_ps(x1), 0x88));
    __m256i v = _mm256_castps_si256(_mm256_shuffle_ps(_mm256_castsi256_ps(x0), _mm256_castsi256_ps(x1), 0xDD));
    __m256i t = mlkem_fqmul_avx2(vz, v, vq, vqinv);
    __m256i u2 = mlkem_barrett_avx2(_mm256_add_epi16(u, t), vq, vbarrett, vhalf);
    __m256i v2 = mlkem_barrett_avx2(_mm256_sub_epi16(u, t), vq, vbarrett, vhalf);
    _mm256_storeu_si256((__m256i *)(f->c + start), _mm256_unpacklo_epi32(u2, v2));
    _mm256_storeu_si256((__m256i *)(f->c + start + 16), _mm256_unpackhi_epi32(u2, v2));
  }
}

__attribute__((target("avx2")))
static void ntt_inverse_avx2(mlkem_poly *f) {
  const __m256i vq = _mm256_set1_epi16(MLKEM_Q);
  const __m256i vqinv = _mm256_set1_epi16((int16_t)-3327);
  const __m256i vbarrett = _mm256_set1_epi16(20159);
  const __m256i vhalf = _mm256_set1_epi16(1 << 9);
  const __m256i vinv = _mm256_set1_epi16(MLKEM_INV128_R2);
  size_t k = 127;

  /* len = 2 */
  for (size_t start = 0; start < MLKEM_N; start += 32) {
    int16_t z0 = mlkem_zetas[k--];
    int16_t z1 = mlkem_zetas[k--];
    int16_t z2 = mlkem_zetas[k--];
    int16_t z3 = mlkem_zetas[k--];
    int16_t z4 = mlkem_zetas[k--];
    int16_t z5 = mlkem_zetas[k--];
    int16_t z6 = mlkem_zetas[k--];
    int16_t z7 = mlkem_zetas[k--];
    __m256i vz = _mm256_setr_epi16(z0, z0, z1, z1, z4, z4, z5, z5, z2, z2, z3, z3, z6, z6, z7, z7);
    __m256i x0 = _mm256_loadu_si256((const __m256i *)(f->c + start));
    __m256i x1 = _mm256_loadu_si256((const __m256i *)(f->c + start + 16));
    __m256i u = _mm256_castps_si256(_mm256_shuffle_ps(_mm256_castsi256_ps(x0), _mm256_castsi256_ps(x1), 0x88));
    __m256i v = _mm256_castps_si256(_mm256_shuffle_ps(_mm256_castsi256_ps(x0), _mm256_castsi256_ps(x1), 0xDD));
    __m256i u2 = mlkem_barrett_avx2(_mm256_add_epi16(u, v), vq, vbarrett, vhalf);
    __m256i v2 = mlkem_fqmul_avx2(vz, _mm256_sub_epi16(v, u), vq, vqinv);
    _mm256_storeu_si256((__m256i *)(f->c + start), _mm256_unpacklo_epi32(u2, v2));
    _mm256_storeu_si256((__m256i *)(f->c + start + 16), _mm256_unpackhi_epi32(u2, v2));
  }

  /* len = 4 */
  for (size_t start = 0; start < MLKEM_N; start += 32) {
    int16_t z0 = mlkem_zetas[k--];
    int16_t z1 = mlkem_zetas[k--];
    int16_t z2 = mlkem_zetas[k--];
    int16_t z3 = mlkem_zetas[k--];
    __m256i vz = _mm256_setr_epi16(z0, z0, z0, z0, z2, z2, z2, z2, z1, z1, z1, z1, z3, z3, z3, z3);
    __m256i x0 = _mm256_loadu_si256((const __m256i *)(f->c + start));
    __m256i x1 = _mm256_loadu_si256((const __m256i *)(f->c + start + 16));
    __m256i u = _mm256_unpacklo_epi64(x0, x1);
    __m256i v = _mm256_unpackhi_epi64(x0, x1);
    __m256i u2 = mlkem_barrett_avx2(_mm256_add_epi16(u, v), vq, vbarrett, vhalf);
    __m256i v2 = mlkem_fqmul_avx2(vz, _mm256_sub_epi16(v, u), vq, vqinv);
    _mm256_storeu_si256((__m256i *)(f->c + start), _mm256_unpacklo_epi64(u2, v2));
    _mm256_storeu_si256((__m256i *)(f->c + start + 16), _mm256_unpackhi_epi64(u2, v2));
  }

  /* len = 8 */
  for (size_t start = 0; start < MLKEM_N; start += 32) {
    int16_t z0 = mlkem_zetas[k--];
    int16_t z1 = mlkem_zetas[k--];
    __m256i vz = _mm256_setr_epi16(z0, z0, z0, z0, z0, z0, z0, z0, z1, z1, z1, z1, z1, z1, z1, z1);
    __m256i x0 = _mm256_loadu_si256((const __m256i *)(f->c + start));
    __m256i x1 = _mm256_loadu_si256((const __m256i *)(f->c + start + 16));
    __m256i u = _mm256_permute2x128_si256(x0, x1, 0x20);
    __m256i v = _mm256_permute2x128_si256(x0, x1, 0x31);
    __m256i u2 = mlkem_barrett_avx2(_mm256_add_epi16(u, v), vq, vbarrett, vhalf);
    __m256i v2 = mlkem_fqmul_avx2(vz, _mm256_sub_epi16(v, u), vq, vqinv);
    _mm256_storeu_si256((__m256i *)(f->c + start), _mm256_permute2x128_si256(u2, v2, 0x20));
    _mm256_storeu_si256((__m256i *)(f->c + start + 16), _mm256_permute2x128_si256(u2, v2, 0x31));
  }

  for (size_t len = 16; len <= 128; len <<= 1) {
    for (size_t start = 0; start < MLKEM_N; start += 2 * len) {
      __m256i vz = _mm256_set1_epi16(mlkem_zetas[k--]);
      for (size_t j = start; j < start + len; j += 16) {
        __m256i u = _mm256_loadu_si256((const __m256i *)(f->c + j));
        __m256i v = _mm256_loadu_si256((const __m256i *)(f->c + j + len));
        __m256i u2 = mlkem_barrett_avx2(_mm256_add_epi16(u, v), vq, vbarrett, vhalf);
        __m256i v2 = mlkem_fqmul_avx2(vz, _mm256_sub_epi16(v, u), vq, vqinv);
        if (len == 128) {
          u2 = mlkem_fqmul_avx2(u2, vinv, vq, vqinv);
          v2 = mlkem_fqmul_avx2(v2, vinv, vq, vqinv);
        }
        _mm256_storeu_si256((__m256i *)(f->c + j), u2);
        _mm256_storeu_si256((__m256i *)(f->c + j + len), v2);
      }
    }
  }
}

__attribute__((target("avx2")))
static void ntt_inner3_avx2(mlkem_poly *out, const mlkem_poly *a0, const mlkem_poly *a1, const mlkem_poly *a2,
                            const mlkem_poly *b0, const mlkem_poly *b1, const mlkem_poly *b2) {
  const __m256i vq = _mm256_set1_epi16(MLKEM_Q);
  const __m256i vqinv = _mm256_set1_epi16((int16_t)-3327);
  const __m256i vbarrett = _mm256_set1_epi16(20159);
  const __m256i vhalf = _mm256_set1_epi16(1 << 9);
  const __m256i shuf_deint = _mm256_setr_epi8(
      0, 1, 4, 5, 8, 9, 12, 13, 2, 3, 6, 7, 10, 11, 14, 15, 0, 1, 4, 5, 8, 9, 12, 13, 2, 3, 6, 7, 10, 11, 14, 15);
  const __m256i shuf_int = _mm256_setr_epi8(
      0, 1, 8, 9, 2, 3, 10, 11, 4, 5, 12, 13, 6, 7, 14, 15, 0, 1, 8, 9, 2, 3, 10, 11, 4, 5, 12, 13, 6, 7, 14, 15);

  const mlkem_poly *as[3] = {a0, a1, a2};
  const mlkem_poly *bs[3] = {b0, b1, b2};

  for (size_t blk = 0; blk < MLKEM_N; blk += 32) {
    size_t gi = 64 + (blk >> 2);
    int16_t g0 = mlkem_zetas[gi], g1 = mlkem_zetas[gi + 1], g2 = mlkem_zetas[gi + 2], g3 = mlkem_zetas[gi + 3];
    int16_t g4 = mlkem_zetas[gi + 4], g5 = mlkem_zetas[gi + 5], g6 = mlkem_zetas[gi + 6], g7 = mlkem_zetas[gi + 7];
    __m256i vg = _mm256_setr_epi16(g0, (int16_t)-g0, g1, (int16_t)-g1, g4, (int16_t)-g4, g5, (int16_t)-g5, g2, (int16_t)-g2,
                                   g3, (int16_t)-g3, g6, (int16_t)-g6, g7, (int16_t)-g7);

    __m256i acc_ev = _mm256_setzero_si256();
    __m256i acc_od = _mm256_setzero_si256();
    for (size_t t = 0; t < 3; t++) {
      __m256i ax0 = _mm256_shuffle_epi8(_mm256_loadu_si256((const __m256i *)(as[t]->c + blk)), shuf_deint);
      __m256i ax1 = _mm256_shuffle_epi8(_mm256_loadu_si256((const __m256i *)(as[t]->c + blk + 16)), shuf_deint);
      __m256i a_ev = _mm256_unpacklo_epi64(ax0, ax1);
      __m256i a_od = _mm256_unpackhi_epi64(ax0, ax1);

      __m256i bx0 = _mm256_shuffle_epi8(_mm256_loadu_si256((const __m256i *)(bs[t]->c + blk)), shuf_deint);
      __m256i bx1 = _mm256_shuffle_epi8(_mm256_loadu_si256((const __m256i *)(bs[t]->c + blk + 16)), shuf_deint);
      __m256i b_ev = _mm256_unpacklo_epi64(bx0, bx1);
      __m256i b_od = _mm256_unpackhi_epi64(bx0, bx1);

      __m256i p0 = mlkem_fqmul_avx2(a_ev, b_ev, vq, vqinv);
      __m256i p1 = mlkem_fqmul_avx2(mlkem_fqmul_avx2(a_od, b_od, vq, vqinv), vg, vq, vqinv);
      acc_ev = _mm256_add_epi16(acc_ev, _mm256_add_epi16(p0, p1));

      __m256i q0 = mlkem_fqmul_avx2(a_ev, b_od, vq, vqinv);
      __m256i q1 = mlkem_fqmul_avx2(a_od, b_ev, vq, vqinv);
      acc_od = _mm256_add_epi16(acc_od, _mm256_add_epi16(q0, q1));
    }
    acc_ev = mlkem_barrett_avx2(acc_ev, vq, vbarrett, vhalf);
    acc_od = mlkem_barrett_avx2(acc_od, vq, vbarrett, vhalf);

    __m256i u0 = _mm256_unpacklo_epi64(acc_ev, acc_od);
    __m256i u1 = _mm256_unpackhi_epi64(acc_ev, acc_od);
    _mm256_storeu_si256((__m256i *)(out->c + blk), _mm256_shuffle_epi8(u0, shuf_int));
    _mm256_storeu_si256((__m256i *)(out->c + blk + 16), _mm256_shuffle_epi8(u1, shuf_int));
  }
}
#endif

static void ntt_forward(mlkem_poly *f) {
#if BC_MLKEM_X86_AVX2
  if (__builtin_cpu_supports("avx2")) {
    ntt_forward_avx2(f);
    return;
  }
#endif
  ntt_forward_portable(f);
}

static void ntt_inverse(mlkem_poly *f) {
#if BC_MLKEM_X86_AVX2
  if (__builtin_cpu_supports("avx2")) {
    ntt_inverse_avx2(f);
    return;
  }
#endif
  ntt_inverse_portable(f);
}

static void ntt_inner3(mlkem_poly *out, const mlkem_poly *a0, const mlkem_poly *a1, const mlkem_poly *a2,
                       const mlkem_poly *b0, const mlkem_poly *b1, const mlkem_poly *b2) {
#if BC_MLKEM_X86_AVX2
  if (__builtin_cpu_supports("avx2")) {
    ntt_inner3_avx2(out, a0, a1, a2, b0, b1, b2);
    return;
  }
#endif
  ntt_inner3_portable(out, a0, a1, a2, b0, b1, b2);
}

static size_t rej_uniform(int16_t *r, size_t len, const uint8_t *buf, size_t buflen) {
  size_t ctr = 0, pos = 0;
  while (ctr < len && pos + 3 <= buflen) {
    uint16_t d1 = (uint16_t)(((uint16_t)buf[pos] | ((uint16_t)buf[pos + 1] << 8)) & 0x0fffu);
    uint16_t d2 = (uint16_t)((((uint16_t)buf[pos + 1] >> 4) | ((uint16_t)buf[pos + 2] << 4)) & 0x0fffu);
    pos += 3;
    if (d1 < MLKEM_Q) r[ctr++] = (int16_t)d1;
    if (ctr < len && d2 < MLKEM_Q) r[ctr++] = (int16_t)d2;
  }
  return ctr;
}

static void sample_ntt(mlkem_poly *out, const uint8_t rho[32], uint8_t ii, uint8_t jj) {
  struct bc_keccak_ctx ctx;
  uint8_t in[34];
  memcpy(in, rho, 32);
  in[32] = ii;
  in[33] = jj;
  bc_keccak_init(&ctx, BC_KECCAK_RATE_SHAKE128, BC_KECCAK_DOMAIN_SHAKE);
  bc_keccak_absorb(&ctx, in, sizeof in);

  uint8_t buf[BC_KECCAK_RATE_SHAKE128];
  size_t ctr = 0;
  while (ctr < MLKEM_N) {
    bc_keccak_squeeze(&ctx, buf, sizeof buf);
    ctr += rej_uniform(out->c + ctr, MLKEM_N - ctr, buf, sizeof buf);
  }
  bc_keccak_clear(&ctx);
}

static void sample_ntt_x4(mlkem_poly *out0, mlkem_poly *out1, mlkem_poly *out2, mlkem_poly *out3, const uint8_t rho[32],
                          uint8_t i0, uint8_t j0, uint8_t i1, uint8_t j1, uint8_t i2, uint8_t j2, uint8_t i3, uint8_t j3) {
  struct bc_keccak_x4_ctx ctx;
  uint8_t in0[34], in1[34], in2[34], in3[34];
  memcpy(in0, rho, 32);
  memcpy(in1, rho, 32);
  memcpy(in2, rho, 32);
  memcpy(in3, rho, 32);
  in0[32] = i0;
  in0[33] = j0;
  in1[32] = i1;
  in1[33] = j1;
  in2[32] = i2;
  in2[33] = j2;
  in3[32] = i3;
  in3[33] = j3;

  bc_keccak_x4_absorb_once(&ctx, BC_KECCAK_RATE_SHAKE128, BC_KECCAK_DOMAIN_SHAKE, in0, in1, in2, in3, 34);

  uint8_t buf0[BC_KECCAK_RATE_SHAKE128];
  uint8_t buf1[BC_KECCAK_RATE_SHAKE128];
  uint8_t buf2[BC_KECCAK_RATE_SHAKE128];
  uint8_t buf3[BC_KECCAK_RATE_SHAKE128];
  size_t c0 = 0, c1 = 0, c2 = 0, c3 = 0;

  while (c0 < MLKEM_N || c1 < MLKEM_N || c2 < MLKEM_N || c3 < MLKEM_N) {
    bc_keccak_x4_squeeze_blocks(&ctx, buf0, buf1, buf2, buf3, 1);
    if (c0 < MLKEM_N) c0 += rej_uniform(out0->c + c0, MLKEM_N - c0, buf0, sizeof buf0);
    if (c1 < MLKEM_N) c1 += rej_uniform(out1->c + c1, MLKEM_N - c1, buf1, sizeof buf1);
    if (c2 < MLKEM_N) c2 += rej_uniform(out2->c + c2, MLKEM_N - c2, buf2, sizeof buf2);
    if (c3 < MLKEM_N) c3 += rej_uniform(out3->c + c3, MLKEM_N - c3, buf3, sizeof buf3);
  }
  bc_keccak_x4_clear(&ctx);
}

static inline uint32_t load32_le(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void poly_cbd2_from_buf(mlkem_poly *out, const uint8_t buf[128]) {
  for (size_t i = 0; i < MLKEM_N / 8; i++) {
    uint32_t t = load32_le(buf + 4 * i);
    uint32_t d = (t & 0x55555555u) + ((t >> 1) & 0x55555555u);
    for (size_t j = 0; j < 8; j++) {
      int16_t a = (int16_t)((d >> (4 * j)) & 0x3u);
      int16_t b = (int16_t)((d >> (4 * j + 2)) & 0x3u);
      out->c[8 * i + j] = (int16_t)(a - b);
    }
  }
}

static void sample_poly_cbd2_x4(mlkem_poly *out0, mlkem_poly *out1, mlkem_poly *out2, mlkem_poly *out3,
                                const uint8_t seed[32], uint8_t n0, uint8_t n1, uint8_t n2, uint8_t n3) {
  struct bc_keccak_x4_ctx ctx;
  uint8_t in0[33], in1[33], in2[33], in3[33];
  uint8_t buf0[BC_KECCAK_RATE_SHAKE256];
  uint8_t buf1[BC_KECCAK_RATE_SHAKE256];
  uint8_t buf2[BC_KECCAK_RATE_SHAKE256];
  uint8_t buf3[BC_KECCAK_RATE_SHAKE256];
  memcpy(in0, seed, 32);
  memcpy(in1, seed, 32);
  memcpy(in2, seed, 32);
  memcpy(in3, seed, 32);
  in0[32] = n0;
  in1[32] = n1;
  in2[32] = n2;
  in3[32] = n3;

  bc_keccak_x4_absorb_once(&ctx, BC_KECCAK_RATE_SHAKE256, BC_KECCAK_DOMAIN_SHAKE, in0, in1, in2, in3, 33);
  bc_keccak_x4_squeeze_blocks(&ctx, buf0, buf1, buf2, buf3, 1);
  bc_keccak_x4_clear(&ctx);

  poly_cbd2_from_buf(out0, buf0);
  poly_cbd2_from_buf(out1, buf1);
  if (out2 != NULL) poly_cbd2_from_buf(out2, buf2);
  if (out3 != NULL) poly_cbd2_from_buf(out3, buf3);

  bc_volatile_zero(in0, sizeof in0);
  bc_volatile_zero(in1, sizeof in1);
  bc_volatile_zero(in2, sizeof in2);
  bc_volatile_zero(in3, sizeof in3);
  bc_volatile_zero(buf0, sizeof buf0);
  bc_volatile_zero(buf1, sizeof buf1);
  bc_volatile_zero(buf2, sizeof buf2);
  bc_volatile_zero(buf3, sizeof buf3);
}

static void poly_encode12(uint8_t out[MLKEM_ENC12], const mlkem_poly *f) {
  for (size_t i = 0; i < MLKEM_N; i += 2) {
    uint16_t c0 = to_canonical(f->c[i]);
    uint16_t c1 = to_canonical(f->c[i + 1]);
    uint32_t x = (uint32_t)c0 | ((uint32_t)c1 << 12);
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
    out->c[i] = (int16_t)c0;
    out->c[i + 1] = (int16_t)c1;
  }
  return BC_OK;
}

static void poly_compress_encode1(uint8_t out[MLKEM_ENC1], const mlkem_poly *f) {
  for (size_t i = 0; i < MLKEM_ENC1; i++) {
    uint8_t b = 0;
    for (size_t j = 0; j < 8; j++) {
      b |= (uint8_t)(compress_d1(to_canonical(f->c[8 * i + j])) << j);
    }
    out[i] = b;
  }
}

static void poly_decode_decompress1(mlkem_poly *out, const uint8_t in[MLKEM_ENC1]) {
  const uint16_t half_q = (MLKEM_Q + 1) / 2;
  for (size_t i = 0; i < MLKEM_N; i++) {
    uint16_t bit = (uint16_t)((in[i >> 3] >> (i & 7u)) & 1u);
    out->c[i] = (int16_t)(bit * half_q);
  }
}

static void poly_compress_encode4(uint8_t out[MLKEM_ENC4], const mlkem_poly *f) {
  for (size_t i = 0; i < MLKEM_N; i += 2) {
    uint8_t c0 = (uint8_t)compress_d4(to_canonical(f->c[i]));
    uint8_t c1 = (uint8_t)compress_d4(to_canonical(f->c[i + 1]));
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
    uint64_t x = (uint64_t)compress_d10(to_canonical(f->c[i])) |
                 ((uint64_t)compress_d10(to_canonical(f->c[i + 1])) << 10) |
                 ((uint64_t)compress_d10(to_canonical(f->c[i + 2])) << 20) |
                 ((uint64_t)compress_d10(to_canonical(f->c[i + 3])) << 30);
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

static void sample_matrix_a(mlkem_poly a[MLKEM_K * MLKEM_K], const uint8_t rho[32], int transposed) {
  if (!transposed) {
    sample_ntt_x4(&a[0], &a[1], &a[2], &a[3], rho, 0, 0, 1, 0, 2, 0, 0, 1);
    sample_ntt_x4(&a[4], &a[5], &a[6], &a[7], rho, 1, 1, 2, 1, 0, 2, 1, 2);
    sample_ntt(&a[8], rho, 2, 2);
  } else {
    sample_ntt_x4(&a[0], &a[1], &a[2], &a[3], rho, 0, 0, 0, 1, 0, 2, 1, 0);
    sample_ntt_x4(&a[4], &a[5], &a[6], &a[7], rho, 1, 1, 1, 2, 2, 0, 2, 1);
    sample_ntt(&a[8], rho, 2, 2);
  }
}

struct mlkem768_pub_ws {
  mlkem_poly a[MLKEM_K * MLKEM_K];
  mlkem_poly s[MLKEM_K];
  mlkem_poly e[MLKEM_K];
  mlkem_poly t_i;
  uint8_t rho[32];
};

struct mlkem768_enc_ws {
  mlkem_poly a[MLKEM_K * MLKEM_K];
  mlkem_poly t[MLKEM_K];
  mlkem_poly r[MLKEM_K];
  mlkem_poly e[MLKEM_K];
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

  sample_matrix_a(ws->a, ws->rho, 0);
  sample_poly_cbd2_x4(&ws->s[0], &ws->s[1], &ws->s[2], &ws->e[0], sigma, 0, 1, 2, 3);
  sample_poly_cbd2_x4(&ws->e[1], &ws->e[2], NULL, NULL, sigma, 4, 5, 0, 0);

  for (size_t i = 0; i < MLKEM_K; i++) {
    ntt_forward(&ws->s[i]);
    ntt_forward(&ws->e[i]);
  }

  for (size_t i = 0; i < MLKEM_K; i++) {
    ntt_inner3(&ws->t[i], &ws->a[i * MLKEM_K + 0], &ws->a[i * MLKEM_K + 1], &ws->a[i * MLKEM_K + 2], &ws->s[0], &ws->s[1],
               &ws->s[2]);
    for (size_t j = 0; j < MLKEM_N; j++) {
      ws->t[i].c[j] = barrett_reduce((int16_t)(fqmul(ws->t[i].c[j], MLKEM_MONT_R2) + ws->e[i].c[j]));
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
  sample_poly_cbd2_x4(&ws->ur[0], &ws->ur[1], &ws->ur[2], &ws->e[0], rnd, 0, 1, 2, 3);
  sample_poly_cbd2_x4(&ws->e[1], &ws->e[2], &ws->v, NULL, rnd, 4, 5, 6, 0);
  for (size_t i = 0; i < MLKEM_K; i++) ntt_forward(&ws->ur[i]);

  for (size_t i = 0; i < MLKEM_K; i++) {
    ntt_inner3(&ws->acc, &ws->a[0 * MLKEM_K + i], &ws->a[1 * MLKEM_K + i], &ws->a[2 * MLKEM_K + i], &ws->ur[0], &ws->ur[1],
               &ws->ur[2]);
    ntt_inverse(&ws->acc);
    poly_add(&ws->acc, &ws->e[i], &ws->acc);
    poly_compress_encode10(ct + i * MLKEM_ENC10, &ws->acc);
  }

  poly_decode_decompress1(&ws->mu, m);
  ntt_inner3(&ws->acc, &ws->t[0], &ws->t[1], &ws->t[2], &ws->ur[0], &ws->ur[1], &ws->ur[2]);
  ntt_inverse(&ws->acc);
  poly_add(&ws->v, &ws->v, &ws->acc);
  poly_add(&ws->v, &ws->v, &ws->mu);
  poly_compress_encode4(ct + MLKEM_K * MLKEM_ENC10, &ws->v);
}

int bc_mlkem768_public(const uint8_t *seed, size_t seed_len, uint8_t *ek, size_t ek_len) {
  if (seed == NULL || ek == NULL || seed_len != MLKEM_SEED_SIZE || ek_len != MLKEM_EK_SIZE) return BC_ERR_INVALID;
  struct mlkem768_pub_ws *ws = (struct mlkem768_pub_ws *)bc_pq_alloc_uninit(sizeof *ws, _Alignof(struct mlkem768_pub_ws));
  if (ws == NULL) return BC_ERR_FAILED;

  uint8_t g_in[33];
  uint8_t g_out[64];
  memcpy(g_in, seed, 32);
  g_in[32] = MLKEM_K;
  bc_sha3_512_raw(g_in, sizeof g_in, g_out);
  memcpy(ws->rho, g_out, 32);
  const uint8_t *sigma = g_out + 32;

  sample_matrix_a(ws->a, ws->rho, 0);
  sample_poly_cbd2_x4(&ws->s[0], &ws->s[1], &ws->s[2], &ws->e[0], sigma, 0, 1, 2, 3);
  sample_poly_cbd2_x4(&ws->e[1], &ws->e[2], NULL, NULL, sigma, 4, 5, 0, 0);

  for (size_t i = 0; i < MLKEM_K; i++) {
    ntt_forward(&ws->s[i]);
    ntt_forward(&ws->e[i]);
  }
  for (size_t i = 0; i < MLKEM_K; i++) {
    ntt_inner3(&ws->t_i, &ws->a[i * MLKEM_K + 0], &ws->a[i * MLKEM_K + 1], &ws->a[i * MLKEM_K + 2], &ws->s[0], &ws->s[1],
               &ws->s[2]);
    for (size_t j = 0; j < MLKEM_N; j++) {
      ws->t_i.c[j] = (int16_t)(fqmul(ws->t_i.c[j], MLKEM_MONT_R2) + ws->e[i].c[j]);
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
  struct mlkem768_enc_ws *ws = (struct mlkem768_enc_ws *)bc_pq_alloc_uninit(sizeof *ws, _Alignof(struct mlkem768_enc_ws));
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

  sample_matrix_a(ws->a, ws->rho, 1);
  sample_poly_cbd2_x4(&ws->r[0], &ws->r[1], &ws->r[2], &ws->e[0], rnd, 0, 1, 2, 3);
  sample_poly_cbd2_x4(&ws->e[1], &ws->e[2], &ws->v, NULL, rnd, 4, 5, 6, 0);
  for (size_t i = 0; i < MLKEM_K; i++) ntt_forward(&ws->r[i]);

  for (size_t i = 0; i < MLKEM_K; i++) {
    ntt_inner3(&ws->acc, &ws->a[i * MLKEM_K + 0], &ws->a[i * MLKEM_K + 1], &ws->a[i * MLKEM_K + 2], &ws->r[0], &ws->r[1],
               &ws->r[2]);
    ntt_inverse(&ws->acc);
    poly_add(&ws->acc, &ws->e[i], &ws->acc);
    poly_compress_encode10(ct + i * MLKEM_ENC10, &ws->acc);
  }

  poly_decode_decompress1(&ws->mu, m);
  ntt_inner3(&ws->acc, &ws->t[0], &ws->t[1], &ws->t[2], &ws->r[0], &ws->r[1], &ws->r[2]);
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
  struct mlkem768_dec_ws *ws = (struct mlkem768_dec_ws *)bc_pq_alloc_uninit(sizeof *ws, _Alignof(struct mlkem768_dec_ws));
  if (ws == NULL) return BC_ERR_FAILED;

  mlkem768_derive_key(ws, seed);

  /* K-PKE.Decrypt (FIPS 203 Algorithm 15). */
  for (size_t i = 0; i < MLKEM_K; i++) {
    poly_decode_decompress10(&ws->ur[i], ct + i * MLKEM_ENC10);
    ntt_forward(&ws->ur[i]);
  }
  poly_decode_decompress4(&ws->v, ct + MLKEM_K * MLKEM_ENC10);

  ntt_inner3(&ws->acc, &ws->s[0], &ws->s[1], &ws->s[2], &ws->ur[0], &ws->ur[1], &ws->ur[2]);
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

/* -------------------------------------------------------------------------
 * Fused X-Wing hybrid KEM (ML-KEM-768 || X25519 + SHA3-256 combiner)
 * ------------------------------------------------------------------------- */
enum {
  XWING_SEED_SIZE = 32,
  XWING_ESEED_SIZE = 64,
  XWING_PK_SIZE = MLKEM_EK_SIZE + 32,
  XWING_CT_SIZE = MLKEM_CT_SIZE + 32,
  XWING_SS_SIZE = 32
};

static const uint8_t xwing_label[6] = {0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c};

int bc_xwing_public(const uint8_t *seed, size_t seed_len, uint8_t *pk, size_t pk_len) {
  if (seed == NULL || pk == NULL || seed_len != XWING_SEED_SIZE || pk_len != XWING_PK_SIZE) {
    return BC_ERR_INVALID;
  }
  uint8_t expanded[96];
  bc_shake256_raw(seed, XWING_SEED_SIZE, expanded, sizeof expanded);
  int st = bc_mlkem768_public(expanded, MLKEM_SEED_SIZE, pk, MLKEM_EK_SIZE);
  if (st == BC_OK) st = bc_x25519_public(expanded + MLKEM_SEED_SIZE, 32, pk + MLKEM_EK_SIZE, 32);
  bc_volatile_zero(expanded, sizeof expanded);
  if (st != BC_OK) bc_volatile_zero(pk, pk_len);
  return st;
}

int bc_xwing_encapsulate(const uint8_t *pk, size_t pk_len, const uint8_t *seed, size_t seed_len, uint8_t *ss, size_t ss_len,
                         uint8_t *ct, size_t ct_len) {
  if (pk == NULL || seed == NULL || ss == NULL || ct == NULL || pk_len != XWING_PK_SIZE || seed_len != XWING_ESEED_SIZE ||
      ss_len != XWING_SS_SIZE || ct_len != XWING_CT_SIZE) {
    return BC_ERR_INVALID;
  }
  uint8_t buf[134];
  int st = bc_mlkem768_encapsulate(pk, MLKEM_EK_SIZE, seed, 32, buf, 32, ct, MLKEM_CT_SIZE);
  if (st == BC_OK) st = bc_x25519_public(seed + 32, 32, ct + MLKEM_CT_SIZE, 32);
  if (st == BC_OK) st = bc_x25519_shared(seed + 32, 32, pk + MLKEM_EK_SIZE, 32, buf + 32, 32);
  if (st == BC_OK) {
    memcpy(buf + 64, ct + MLKEM_CT_SIZE, 32);
    memcpy(buf + 96, pk + MLKEM_EK_SIZE, 32);
    memcpy(buf + 128, xwing_label, sizeof xwing_label);
    bc_sha3_256_raw(buf, sizeof buf, ss);
  }
  bc_volatile_zero(buf, sizeof buf);
  if (st != BC_OK) {
    bc_volatile_zero(ss, ss_len);
    bc_volatile_zero(ct, ct_len);
  }
  return st;
}

int bc_xwing_decapsulate(const uint8_t *seed, size_t seed_len, const uint8_t *ct, size_t ct_len, uint8_t *ss, size_t ss_len) {
  if (seed == NULL || ct == NULL || ss == NULL || seed_len != XWING_SEED_SIZE || ct_len != XWING_CT_SIZE ||
      ss_len != XWING_SS_SIZE) {
    return BC_ERR_INVALID;
  }
  uint8_t expanded[96];
  uint8_t buf[134];
  bc_shake256_raw(seed, XWING_SEED_SIZE, expanded, sizeof expanded);
  int st = bc_mlkem768_decapsulate(expanded, MLKEM_SEED_SIZE, ct, MLKEM_CT_SIZE, buf, 32);
  if (st == BC_OK) st = bc_x25519_public(expanded + MLKEM_SEED_SIZE, 32, buf + 96, 32);
  if (st == BC_OK) st = bc_x25519_shared(expanded + MLKEM_SEED_SIZE, 32, ct + MLKEM_CT_SIZE, 32, buf + 32, 32);
  bc_volatile_zero(expanded, sizeof expanded);
  if (st == BC_OK) {
    memcpy(buf + 64, ct + MLKEM_CT_SIZE, 32);
    memcpy(buf + 128, xwing_label, sizeof xwing_label);
    bc_sha3_256_raw(buf, sizeof buf, ss);
  }
  bc_volatile_zero(buf, sizeof buf);
  if (st != BC_OK) bc_volatile_zero(ss, ss_len);
  return st;
}
