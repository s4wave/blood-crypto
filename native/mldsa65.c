/* Portable ISO C11 FIPS 204 ML-DSA-65 implementation.
 *
 * Parameter set: k=6, l=5, eta=4, gamma1=2^19, gamma2=(q-1)/32,
 * lambda=192, tau=49, omega=55, q=8380417.
 *
 * Constant-time signed 32-bit lazy Montgomery NTT, fused 5-term inner product,
 * 4-way batched Keccak sampling, and constant-time rejection bounds checking.
 * Compiles with zero OS headers on native targets and wasm32-unknown-unknown.
 */
#include "api.h"
#include "keccak.h"
#include "pq_alloc.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if defined(__x86_64__) && !defined(__wasm__) && !defined(_WIN32) && (defined(__clang__) || defined(__GNUC__))
#define BC_MLDSA_X86_AVX2 1
#include <immintrin.h>
#else
#define BC_MLDSA_X86_AVX2 0
#endif

enum {
  MLDSA_N = 256,
  MLDSA_K = 6,
  MLDSA_L = 5,
  MLDSA_ETA = 4,
  MLDSA_TAU = 49,
  MLDSA_OMEGA = 55,
  MLDSA_BETA = MLDSA_TAU * MLDSA_ETA,
  MLDSA_Q = 8380417u,
  MLDSA_INV_N_R2 = 41978, /* 256^-1 * 2^64 mod q */
  MLDSA_GAMMA1 = 1u << 19,
  MLDSA_GAMMA2 = (MLDSA_Q - 1u) / 32u,
  MLDSA_SEED_SIZE = 32,
  MLDSA_PK_SIZE = 1952,
  MLDSA_SIG_SIZE = 3309,
  MLDSA_CH_SIZE = 48,
  MLDSA_Z_POLY_BYTES = 640,
  MLDSA_T1_POLY_BYTES = 320,
  MLDSA_MAX_CTX_LEN = 255,
  MLDSA_Y_BLOCKS = 5 /* 5 * 136 = 680 >= 640 */
};

/* q^-1 mod 2^32 (stored as uint32_t rather than enum for strict ISO C11). */
static const uint32_t MLDSA_QINV = 58728449u;

typedef struct {
  int32_t c[MLDSA_N];
} mldsa_poly;

/* zeta^BitRev8(k) * 2^32 mod q in centered [-q/2, q/2]. */
static const int32_t mldsa_zetas[256] = {
    -4186625, 25847,    -2608894, -518909,  237124,   -777960,  -876248,  466468,   1826347,  2353451,  -359251,  -2091905,
    3119733,  -2884855, 3111497,  2680103,  2725464,  1024112,  -1079900, 3585928,  -549488,  -1119584, 2619752,  -2108549,
    -2118186, -3859737, -1399561, -3277672, 1757237,  -19422,   4010497,  280005,   2706023,  95776,    3077325,  3530437,
    -1661693, -3592148, -2537516, 3915439,  -3861115, -3043716, 3574422,  -2867647, 3539968,  -300467,  2348700,  -539299,
    -1699267, -1643818, 3505694,  -3821735, 3507263,  -2140649, -1600420, 3699596,  811944,   531354,   954230,   3881043,
    3900724,  -2556880, 2071892,  -2797779, -3930395, -1528703, -3677745, -3041255, -1452451, 3475950,  2176455,  -1585221,
    -1257611, 1939314,  -4083598, -1000202, -3190144, -3157330, -3632928, 126922,   3412210,  -983419,  2147896,  2715295,
    -2967645, -3693493, -411027,  -2477047, -671102,  -1228525, -22981,   -1308169, -381987,  1349076,  1852771,  -1430430,
    -3343383, 264944,   508951,   3097992,  44288,    -1100098, 904516,   3958618,  -3724342, -8578,    1653064,  -3249728,
    2389356,  -210977,  759969,   -1316856, 189548,   -3553272, 3159746,  -1851402, -2409325, -177440,  1315589,  1341330,
    1285669,  -1584928, -812732,  -1439742, -3019102, -3881060, -3628969, 3839961,  2091667,  3407706,  2316500,  3817976,
    -3342478, 2244091,  -2446433, -3562462, 266997,   2434439,  -1235728, 3513181,  -3520352, -3759364, -1197226, -3193378,
    900702,   1859098,  909542,   819034,   495491,   -1613174, -43260,   -522500,  -655327,  -3122442, 2031748,  3207046,
    -3556995, -525098,  -768622,  -3595838, 342297,   286988,   -2437823, 4108315,  3437287,  -3342277, 1735879,  203044,
    2842341,  2691481,  -2590150, 1265009,  4055324,  1247620,  2486353,  1595974,  -3767016, 1250494,  2635921,  -3548272,
    -2994039, 1869119,  1903435,  -1050970, -1333058, 1237275,  -3318210, -1430225, -451100,  1312455,  3306115,  -1962642,
    -1279661, 1917081,  -2546312, -1374803, 1500165,  777191,   2235880,  3406031,  -542412,  -2831860, -1671176, -1846953,
    -2584293, -3724270, 594136,   -3776993, -2013608, 2432395,  2454455,  -164721,  1957272,  3369112,  185531,   -1207385,
    -3183426, 162844,   1616392,  3014001,  810149,   1652634,  -3694233, -1799107, -3038916, 3523897,  3866901,  269760,
    2213111,  -975884,  1717735,  472078,   -426683,  1723600,  -1803090, 1910376,  -1667432, -1104333, -260646,  -3833893,
    -2939036, -2235985, -420899,  -2286327, 183443,   -976891,  1612842,  -3545687, -554416,  3919660,  -48306,   -1362209,
    3937738,  1400424,  -846154,  1976782,
};

static inline int32_t montgomery_reduce(int64_t a) {
  int32_t t = (int32_t)((uint32_t)a * MLDSA_QINV);
  return (int32_t)((uint64_t)(a - (int64_t)t * (int64_t)MLDSA_Q) >> 32);
}

static inline int32_t reduce32(int32_t a) {
  int32_t t = (int32_t)((uint32_t)((int64_t)a + (1 << 22) + (1LL << 31)) >> 23) - 256;
  return a - t * (int32_t)MLDSA_Q;
}

static inline uint32_t to_canonical(int32_t a) {
  int32_t r = reduce32(a);
  uint32_t neg = (uint32_t)r >> 31;
  return (uint32_t)r + neg * MLDSA_Q;
}

static inline int32_t to_centered(int32_t a) {
  uint32_t x = to_canonical(a);
  uint32_t gt = (MLDSA_Q / 2u - x) >> 31;
  return (int32_t)x - (int32_t)(gt * MLDSA_Q);
}

static inline uint32_t field_inf_norm(int32_t a) {
  uint32_t x = to_canonical(a);
  uint32_t gt = (MLDSA_Q / 2u - x) >> 31;
  uint32_t mask = 0u - gt;
  return (x & ~mask) | ((MLDSA_Q - x) & mask);
}

static inline uint32_t ct_abs_i32(int32_t x) {
  uint32_t ux = (uint32_t)x;
  uint32_t neg = ux >> 31;
  uint32_t mask = 0u - neg;
  return (ux ^ mask) + neg;
}

static void poly_add_inplace(mldsa_poly *a, const mldsa_poly *b) {
  for (size_t i = 0; i < MLDSA_N; i++) a->c[i] += b->c[i];
}

static void poly_sub_inplace(mldsa_poly *a, const mldsa_poly *b) {
  for (size_t i = 0; i < MLDSA_N; i++) a->c[i] -= b->c[i];
}

static void ntt_mul_portable(mldsa_poly *out, const mldsa_poly *a, const mldsa_poly *b) {
  for (size_t i = 0; i < MLDSA_N; i++) out->c[i] = montgomery_reduce((int64_t)a->c[i] * (int64_t)b->c[i]);
}

static void ntt_mul_acc_portable(mldsa_poly *acc, const mldsa_poly *a, const mldsa_poly *b) {
  for (size_t i = 0; i < MLDSA_N; i++) acc->c[i] += montgomery_reduce((int64_t)a->c[i] * (int64_t)b->c[i]);
}

/* Fused 5-term inner product in NTT domain; single Montgomery reduction per coeff. */
static void ntt_inner5_portable(mldsa_poly *out, const mldsa_poly a[MLDSA_L], const mldsa_poly b[MLDSA_L]) {
  for (size_t i = 0; i < MLDSA_N; i++) {
    int64_t sum = (int64_t)a[0].c[i] * (int64_t)b[0].c[i] + (int64_t)a[1].c[i] * (int64_t)b[1].c[i] +
                  (int64_t)a[2].c[i] * (int64_t)b[2].c[i] + (int64_t)a[3].c[i] * (int64_t)b[3].c[i] +
                  (int64_t)a[4].c[i] * (int64_t)b[4].c[i];
    out->c[i] = montgomery_reduce(sum);
  }
}

static void ntt_forward_portable(mldsa_poly *f) {
  size_t m = 0;
  for (size_t len = 128; len >= 1; len >>= 1) {
    for (size_t start = 0; start < MLDSA_N; start += 2 * len) {
      int32_t zeta = mldsa_zetas[++m];
      for (size_t j = start; j < start + len; j++) {
        int32_t t = montgomery_reduce((int64_t)zeta * (int64_t)f->c[j + len]);
        f->c[j + len] = f->c[j] - t;
        f->c[j] = f->c[j] + t;
      }
    }
  }
}

static void ntt_inverse_portable(mldsa_poly *f) {
  size_t m = 255;
  for (size_t len = 1; len < MLDSA_N; len <<= 1) {
    for (size_t start = 0; start < MLDSA_N; start += 2 * len) {
      int32_t zeta = -mldsa_zetas[m--];
      for (size_t j = start; j < start + len; j++) {
        int32_t t = f->c[j];
        f->c[j] = t + f->c[j + len];
        f->c[j + len] = montgomery_reduce((int64_t)zeta * (int64_t)(t - f->c[j + len]));
      }
    }
  }
  for (size_t i = 0; i < MLDSA_N; i++) {
    f->c[i] = montgomery_reduce((int64_t)MLDSA_INV_N_R2 * (int64_t)f->c[i]);
  }
}

#if BC_MLDSA_X86_AVX2
__attribute__((target("avx2")))
static inline __m256i mldsa_mont_mul_avx2(__m256i a, __m256i b, __m256i vq, __m256i vqinv) {
  __m256i p_lo = _mm256_mul_epi32(a, b);
  __m256i t_lo = _mm256_mullo_epi32(p_lo, vqinv);
  __m256i q_lo = _mm256_mul_epi32(t_lo, vq);
  __m256i r_lo = _mm256_srli_epi64(_mm256_sub_epi64(p_lo, q_lo), 32);

  __m256i a_hi = _mm256_srli_epi64(a, 32);
  __m256i b_hi = _mm256_srli_epi64(b, 32);
  __m256i p_hi = _mm256_mul_epi32(a_hi, b_hi);
  __m256i t_hi = _mm256_mullo_epi32(p_hi, vqinv);
  __m256i q_hi = _mm256_mul_epi32(t_hi, vq);
  __m256i r_hi = _mm256_sub_epi64(p_hi, q_hi);

  return _mm256_blend_epi32(r_lo, r_hi, 0xAA);
}

__attribute__((target("avx2")))
static void ntt_mul_avx2(mldsa_poly *out, const mldsa_poly *a, const mldsa_poly *b) {
  const __m256i vq = _mm256_set1_epi32((int32_t)MLDSA_Q);
  const __m256i vqinv = _mm256_set1_epi32((int32_t)MLDSA_QINV);
  for (size_t i = 0; i < MLDSA_N; i += 8) {
    __m256i va = _mm256_loadu_si256((const __m256i *)(a->c + i));
    __m256i vb = _mm256_loadu_si256((const __m256i *)(b->c + i));
    _mm256_storeu_si256((__m256i *)(out->c + i), mldsa_mont_mul_avx2(va, vb, vq, vqinv));
  }
}

__attribute__((target("avx2")))
static void ntt_mul_acc_avx2(mldsa_poly *acc, const mldsa_poly *a, const mldsa_poly *b) {
  const __m256i vq = _mm256_set1_epi32((int32_t)MLDSA_Q);
  const __m256i vqinv = _mm256_set1_epi32((int32_t)MLDSA_QINV);
  for (size_t i = 0; i < MLDSA_N; i += 8) {
    __m256i vc = _mm256_loadu_si256((const __m256i *)(acc->c + i));
    __m256i va = _mm256_loadu_si256((const __m256i *)(a->c + i));
    __m256i vb = _mm256_loadu_si256((const __m256i *)(b->c + i));
    _mm256_storeu_si256((__m256i *)(acc->c + i), _mm256_add_epi32(vc, mldsa_mont_mul_avx2(va, vb, vq, vqinv)));
  }
}

__attribute__((target("avx2")))
static void ntt_inner5_avx2(mldsa_poly *out, const mldsa_poly a[MLDSA_L], const mldsa_poly b[MLDSA_L]) {
  const __m256i vq = _mm256_set1_epi32((int32_t)MLDSA_Q);
  const __m256i vqinv = _mm256_set1_epi32((int32_t)MLDSA_QINV);
  for (size_t i = 0; i < MLDSA_N; i += 8) {
    __m256i va0 = _mm256_loadu_si256((const __m256i *)(a[0].c + i));
    __m256i vb0 = _mm256_loadu_si256((const __m256i *)(b[0].c + i));
    __m256i slo = _mm256_mul_epi32(va0, vb0);
    __m256i shi = _mm256_mul_epi32(_mm256_srli_epi64(va0, 32), _mm256_srli_epi64(vb0, 32));
    for (size_t t = 1; t < MLDSA_L; t++) {
      __m256i va = _mm256_loadu_si256((const __m256i *)(a[t].c + i));
      __m256i vb = _mm256_loadu_si256((const __m256i *)(b[t].c + i));
      slo = _mm256_add_epi64(slo, _mm256_mul_epi32(va, vb));
      shi = _mm256_add_epi64(shi, _mm256_mul_epi32(_mm256_srli_epi64(va, 32), _mm256_srli_epi64(vb, 32)));
    }
    __m256i t_lo = _mm256_mullo_epi32(slo, vqinv);
    __m256i r_lo = _mm256_srli_epi64(_mm256_sub_epi64(slo, _mm256_mul_epi32(t_lo, vq)), 32);
    __m256i t_hi = _mm256_mullo_epi32(shi, vqinv);
    __m256i r_hi = _mm256_sub_epi64(shi, _mm256_mul_epi32(t_hi, vq));
    _mm256_storeu_si256((__m256i *)(out->c + i), _mm256_blend_epi32(r_lo, r_hi, 0xAA));
  }
}

__attribute__((target("avx2")))
static void ntt_forward_avx2(mldsa_poly *f) {
  const __m256i vq = _mm256_set1_epi32((int32_t)MLDSA_Q);
  const __m256i vqinv = _mm256_set1_epi32((int32_t)MLDSA_QINV);
  size_t m = 0;

  for (size_t len = 128; len >= 8; len >>= 1) {
    for (size_t start = 0; start < MLDSA_N; start += 2 * len) {
      __m256i vz = _mm256_set1_epi32(mldsa_zetas[++m]);
      for (size_t j = start; j < start + len; j += 8) {
        __m256i u = _mm256_loadu_si256((const __m256i *)(f->c + j));
        __m256i v = _mm256_loadu_si256((const __m256i *)(f->c + j + len));
        __m256i t = mldsa_mont_mul_avx2(vz, v, vq, vqinv);
        _mm256_storeu_si256((__m256i *)(f->c + j), _mm256_add_epi32(u, t));
        _mm256_storeu_si256((__m256i *)(f->c + j + len), _mm256_sub_epi32(u, t));
      }
    }
  }

  /* len = 4 */
  for (size_t start = 0; start < MLDSA_N; start += 16) {
    int32_t z0 = mldsa_zetas[++m];
    int32_t z1 = mldsa_zetas[++m];
    __m256i vz = _mm256_setr_epi32(z0, z0, z0, z0, z1, z1, z1, z1);
    __m256i x0 = _mm256_loadu_si256((const __m256i *)(f->c + start));
    __m256i x1 = _mm256_loadu_si256((const __m256i *)(f->c + start + 8));
    __m256i u = _mm256_permute2x128_si256(x0, x1, 0x20);
    __m256i v = _mm256_permute2x128_si256(x0, x1, 0x31);
    __m256i t = mldsa_mont_mul_avx2(vz, v, vq, vqinv);
    __m256i u2 = _mm256_add_epi32(u, t);
    __m256i v2 = _mm256_sub_epi32(u, t);
    _mm256_storeu_si256((__m256i *)(f->c + start), _mm256_permute2x128_si256(u2, v2, 0x20));
    _mm256_storeu_si256((__m256i *)(f->c + start + 8), _mm256_permute2x128_si256(u2, v2, 0x31));
  }

  /* len = 2 */
  for (size_t start = 0; start < MLDSA_N; start += 16) {
    int32_t z0 = mldsa_zetas[++m];
    int32_t z1 = mldsa_zetas[++m];
    int32_t z2 = mldsa_zetas[++m];
    int32_t z3 = mldsa_zetas[++m];
    __m256i vz = _mm256_setr_epi32(z0, z0, z2, z2, z1, z1, z3, z3);
    __m256i x0 = _mm256_loadu_si256((const __m256i *)(f->c + start));
    __m256i x1 = _mm256_loadu_si256((const __m256i *)(f->c + start + 8));
    __m256i u = _mm256_unpacklo_epi64(x0, x1);
    __m256i v = _mm256_unpackhi_epi64(x0, x1);
    __m256i t = mldsa_mont_mul_avx2(vz, v, vq, vqinv);
    __m256i u2 = _mm256_add_epi32(u, t);
    __m256i v2 = _mm256_sub_epi32(u, t);
    _mm256_storeu_si256((__m256i *)(f->c + start), _mm256_unpacklo_epi64(u2, v2));
    _mm256_storeu_si256((__m256i *)(f->c + start + 8), _mm256_unpackhi_epi64(u2, v2));
  }

  /* len = 1 */
  for (size_t start = 0; start < MLDSA_N; start += 16) {
    int32_t z0 = mldsa_zetas[++m];
    int32_t z1 = mldsa_zetas[++m];
    int32_t z2 = mldsa_zetas[++m];
    int32_t z3 = mldsa_zetas[++m];
    int32_t z4 = mldsa_zetas[++m];
    int32_t z5 = mldsa_zetas[++m];
    int32_t z6 = mldsa_zetas[++m];
    int32_t z7 = mldsa_zetas[++m];
    __m256i vz = _mm256_setr_epi32(z0, z1, z4, z5, z2, z3, z6, z7);
    __m256i x0 = _mm256_loadu_si256((const __m256i *)(f->c + start));
    __m256i x1 = _mm256_loadu_si256((const __m256i *)(f->c + start + 8));
    __m256i u = _mm256_castps_si256(_mm256_shuffle_ps(_mm256_castsi256_ps(x0), _mm256_castsi256_ps(x1), 0x88));
    __m256i v = _mm256_castps_si256(_mm256_shuffle_ps(_mm256_castsi256_ps(x0), _mm256_castsi256_ps(x1), 0xDD));
    __m256i t = mldsa_mont_mul_avx2(vz, v, vq, vqinv);
    __m256i u2 = _mm256_add_epi32(u, t);
    __m256i v2 = _mm256_sub_epi32(u, t);
    _mm256_storeu_si256((__m256i *)(f->c + start), _mm256_unpacklo_epi32(u2, v2));
    _mm256_storeu_si256((__m256i *)(f->c + start + 8), _mm256_unpackhi_epi32(u2, v2));
  }
}

__attribute__((target("avx2")))
static void ntt_inverse_avx2(mldsa_poly *f) {
  const __m256i vq = _mm256_set1_epi32((int32_t)MLDSA_Q);
  const __m256i vqinv = _mm256_set1_epi32((int32_t)MLDSA_QINV);
  const __m256i vinv = _mm256_set1_epi32(MLDSA_INV_N_R2);
  size_t m = 255;

  /* len = 1 */
  for (size_t start = 0; start < MLDSA_N; start += 16) {
    int32_t z0 = -mldsa_zetas[m--];
    int32_t z1 = -mldsa_zetas[m--];
    int32_t z2 = -mldsa_zetas[m--];
    int32_t z3 = -mldsa_zetas[m--];
    int32_t z4 = -mldsa_zetas[m--];
    int32_t z5 = -mldsa_zetas[m--];
    int32_t z6 = -mldsa_zetas[m--];
    int32_t z7 = -mldsa_zetas[m--];
    __m256i vz = _mm256_setr_epi32(z0, z1, z4, z5, z2, z3, z6, z7);
    __m256i x0 = _mm256_loadu_si256((const __m256i *)(f->c + start));
    __m256i x1 = _mm256_loadu_si256((const __m256i *)(f->c + start + 8));
    __m256i u = _mm256_castps_si256(_mm256_shuffle_ps(_mm256_castsi256_ps(x0), _mm256_castsi256_ps(x1), 0x88));
    __m256i v = _mm256_castps_si256(_mm256_shuffle_ps(_mm256_castsi256_ps(x0), _mm256_castsi256_ps(x1), 0xDD));
    __m256i u2 = _mm256_add_epi32(u, v);
    __m256i v2 = mldsa_mont_mul_avx2(vz, _mm256_sub_epi32(u, v), vq, vqinv);
    _mm256_storeu_si256((__m256i *)(f->c + start), _mm256_unpacklo_epi32(u2, v2));
    _mm256_storeu_si256((__m256i *)(f->c + start + 8), _mm256_unpackhi_epi32(u2, v2));
  }

  /* len = 2 */
  for (size_t start = 0; start < MLDSA_N; start += 16) {
    int32_t z0 = -mldsa_zetas[m--];
    int32_t z1 = -mldsa_zetas[m--];
    int32_t z2 = -mldsa_zetas[m--];
    int32_t z3 = -mldsa_zetas[m--];
    __m256i vz = _mm256_setr_epi32(z0, z0, z2, z2, z1, z1, z3, z3);
    __m256i x0 = _mm256_loadu_si256((const __m256i *)(f->c + start));
    __m256i x1 = _mm256_loadu_si256((const __m256i *)(f->c + start + 8));
    __m256i u = _mm256_unpacklo_epi64(x0, x1);
    __m256i v = _mm256_unpackhi_epi64(x0, x1);
    __m256i u2 = _mm256_add_epi32(u, v);
    __m256i v2 = mldsa_mont_mul_avx2(vz, _mm256_sub_epi32(u, v), vq, vqinv);
    _mm256_storeu_si256((__m256i *)(f->c + start), _mm256_unpacklo_epi64(u2, v2));
    _mm256_storeu_si256((__m256i *)(f->c + start + 8), _mm256_unpackhi_epi64(u2, v2));
  }

  /* len = 4 */
  for (size_t start = 0; start < MLDSA_N; start += 16) {
    int32_t z0 = -mldsa_zetas[m--];
    int32_t z1 = -mldsa_zetas[m--];
    __m256i vz = _mm256_setr_epi32(z0, z0, z0, z0, z1, z1, z1, z1);
    __m256i x0 = _mm256_loadu_si256((const __m256i *)(f->c + start));
    __m256i x1 = _mm256_loadu_si256((const __m256i *)(f->c + start + 8));
    __m256i u = _mm256_permute2x128_si256(x0, x1, 0x20);
    __m256i v = _mm256_permute2x128_si256(x0, x1, 0x31);
    __m256i u2 = _mm256_add_epi32(u, v);
    __m256i v2 = mldsa_mont_mul_avx2(vz, _mm256_sub_epi32(u, v), vq, vqinv);
    _mm256_storeu_si256((__m256i *)(f->c + start), _mm256_permute2x128_si256(u2, v2, 0x20));
    _mm256_storeu_si256((__m256i *)(f->c + start + 8), _mm256_permute2x128_si256(u2, v2, 0x31));
  }

  for (size_t len = 8; len < MLDSA_N; len <<= 1) {
    for (size_t start = 0; start < MLDSA_N; start += 2 * len) {
      __m256i vz = _mm256_set1_epi32(-mldsa_zetas[m--]);
      for (size_t j = start; j < start + len; j += 8) {
        __m256i u = _mm256_loadu_si256((const __m256i *)(f->c + j));
        __m256i v = _mm256_loadu_si256((const __m256i *)(f->c + j + len));
        __m256i u2 = _mm256_add_epi32(u, v);
        __m256i v2 = mldsa_mont_mul_avx2(vz, _mm256_sub_epi32(u, v), vq, vqinv);
        if (len == 128) {
          u2 = mldsa_mont_mul_avx2(u2, vinv, vq, vqinv);
          v2 = mldsa_mont_mul_avx2(v2, vinv, vq, vqinv);
        }
        _mm256_storeu_si256((__m256i *)(f->c + j), u2);
        _mm256_storeu_si256((__m256i *)(f->c + j + len), v2);
      }
    }
  }
}
#endif

static void ntt_mul(mldsa_poly *out, const mldsa_poly *a, const mldsa_poly *b) {
#if BC_MLDSA_X86_AVX2
  if (__builtin_cpu_supports("avx2")) {
    ntt_mul_avx2(out, a, b);
    return;
  }
#endif
  ntt_mul_portable(out, a, b);
}

static void ntt_mul_acc(mldsa_poly *acc, const mldsa_poly *a, const mldsa_poly *b) {
#if BC_MLDSA_X86_AVX2
  if (__builtin_cpu_supports("avx2")) {
    ntt_mul_acc_avx2(acc, a, b);
    return;
  }
#endif
  ntt_mul_acc_portable(acc, a, b);
}

static void ntt_inner5(mldsa_poly *out, const mldsa_poly a[MLDSA_L], const mldsa_poly b[MLDSA_L]) {
#if BC_MLDSA_X86_AVX2
  if (__builtin_cpu_supports("avx2")) {
    ntt_inner5_avx2(out, a, b);
    return;
  }
#endif
  ntt_inner5_portable(out, a, b);
}

static void ntt_forward(mldsa_poly *f) {
#if BC_MLDSA_X86_AVX2
  if (__builtin_cpu_supports("avx2")) {
    ntt_forward_avx2(f);
    return;
  }
#endif
  ntt_forward_portable(f);
}

static void ntt_inverse(mldsa_poly *f) {
#if BC_MLDSA_X86_AVX2
  if (__builtin_cpu_supports("avx2")) {
    ntt_inverse_avx2(f);
    return;
  }
#endif
  ntt_inverse_portable(f);
}

static size_t rej_uniform(int32_t *r, size_t len, const uint8_t *buf, size_t buflen) {
  size_t ctr = 0, pos = 0;
  while (ctr < len && pos + 3 <= buflen) {
    uint32_t v = ((uint32_t)buf[pos] | ((uint32_t)buf[pos + 1] << 8) | ((uint32_t)buf[pos + 2] << 16)) & 0x7fffffu;
    pos += 3;
    if (v < MLDSA_Q) r[ctr++] = (int32_t)v;
  }
  return ctr;
}

static void sample_ntt(mldsa_poly *out, const uint8_t rho[32], uint8_t s, uint8_t r) {
  struct bc_keccak_ctx ctx;
  uint8_t in[34];
  memcpy(in, rho, 32);
  in[32] = s;
  in[33] = r;
  bc_keccak_init(&ctx, BC_KECCAK_RATE_SHAKE128, BC_KECCAK_DOMAIN_SHAKE);
  bc_keccak_absorb(&ctx, in, sizeof in);

  uint8_t buf[BC_KECCAK_RATE_SHAKE128];
  size_t ctr = 0;
  while (ctr < MLDSA_N) {
    bc_keccak_squeeze(&ctx, buf, sizeof buf);
    ctr += rej_uniform(out->c + ctr, MLDSA_N - ctr, buf, sizeof buf);
  }
  bc_keccak_clear(&ctx);
}

static void sample_ntt_x4(mldsa_poly *out0, mldsa_poly *out1, mldsa_poly *out2, mldsa_poly *out3, const uint8_t rho[32],
                          uint8_t s0, uint8_t r0, uint8_t s1, uint8_t r1, uint8_t s2, uint8_t r2, uint8_t s3, uint8_t r3) {
  struct bc_keccak_x4_ctx ctx;
  uint8_t in0[34], in1[34], in2[34], in3[34];
  memcpy(in0, rho, 32);
  memcpy(in1, rho, 32);
  memcpy(in2, rho, 32);
  memcpy(in3, rho, 32);
  in0[32] = s0;
  in0[33] = r0;
  in1[32] = s1;
  in1[33] = r1;
  in2[32] = s2;
  in2[33] = r2;
  in3[32] = s3;
  in3[33] = r3;

  bc_keccak_x4_absorb_once(&ctx, BC_KECCAK_RATE_SHAKE128, BC_KECCAK_DOMAIN_SHAKE, in0, in1, in2, in3, 34);

  uint8_t buf0[BC_KECCAK_RATE_SHAKE128];
  uint8_t buf1[BC_KECCAK_RATE_SHAKE128];
  uint8_t buf2[BC_KECCAK_RATE_SHAKE128];
  uint8_t buf3[BC_KECCAK_RATE_SHAKE128];
  size_t c0 = 0, c1 = 0, c2 = out2 == NULL ? MLDSA_N : 0, c3 = out3 == NULL ? MLDSA_N : 0;

  while (c0 < MLDSA_N || c1 < MLDSA_N || c2 < MLDSA_N || c3 < MLDSA_N) {
    bc_keccak_x4_squeeze_blocks(&ctx, buf0, buf1, buf2, buf3, 1);
    if (c0 < MLDSA_N) c0 += rej_uniform(out0->c + c0, MLDSA_N - c0, buf0, sizeof buf0);
    if (c1 < MLDSA_N) c1 += rej_uniform(out1->c + c1, MLDSA_N - c1, buf1, sizeof buf1);
    if (c2 < MLDSA_N) c2 += rej_uniform(out2->c + c2, MLDSA_N - c2, buf2, sizeof buf2);
    if (c3 < MLDSA_N) c3 += rej_uniform(out3->c + c3, MLDSA_N - c3, buf3, sizeof buf3);
  }
  bc_keccak_x4_clear(&ctx);
}

static void sample_ntt_pair(mldsa_poly *out0, mldsa_poly *out1, const uint8_t rho[32], uint8_t s0, uint8_t r0, uint8_t s1,
                            uint8_t r1) {
#if BC_MLDSA_X86_AVX2
  if (__builtin_cpu_supports("avx2")) {
    sample_ntt_x4(out0, out1, NULL, NULL, rho, s0, r0, s1, r1, 0, 0, 0, 0);
    return;
  }
#endif
  sample_ntt(out0, rho, s0, r0);
  sample_ntt(out1, rho, s1, r1);
}

static size_t rej_eta4(int32_t *r, size_t len, const uint8_t *buf, size_t buflen) {
  size_t ctr = 0, pos = 0;
  while (ctr < len && pos < buflen) {
    uint8_t b = buf[pos++];
    uint8_t z0 = b & 0x0fu;
    uint8_t z1 = b >> 4;
    if (z0 <= 8u) r[ctr++] = (int32_t)(4 - (int32_t)z0);
    if (ctr < len && z1 <= 8u) r[ctr++] = (int32_t)(4 - (int32_t)z1);
  }
  return ctr;
}

static void sample_bounded_eta4_x4(mldsa_poly *out0, mldsa_poly *out1, mldsa_poly *out2, mldsa_poly *out3,
                                   const uint8_t rho_prime[64], uint8_t i0, uint8_t i1, uint8_t i2, uint8_t i3) {
  struct bc_keccak_x4_ctx ctx;
  uint8_t in0[66], in1[66], in2[66], in3[66];
  memcpy(in0, rho_prime, 64);
  memcpy(in1, rho_prime, 64);
  memcpy(in2, rho_prime, 64);
  memcpy(in3, rho_prime, 64);
  in0[64] = i0;
  in0[65] = 0;
  in1[64] = i1;
  in1[65] = 0;
  in2[64] = i2;
  in2[65] = 0;
  in3[64] = i3;
  in3[65] = 0;

  bc_keccak_x4_absorb_once(&ctx, BC_KECCAK_RATE_SHAKE256, BC_KECCAK_DOMAIN_SHAKE, in0, in1, in2, in3, 66);

  uint8_t buf0[BC_KECCAK_RATE_SHAKE256];
  uint8_t buf1[BC_KECCAK_RATE_SHAKE256];
  uint8_t buf2[BC_KECCAK_RATE_SHAKE256];
  uint8_t buf3[BC_KECCAK_RATE_SHAKE256];
  size_t c0 = 0, c1 = 0, c2 = 0, c3 = out3 == NULL ? MLDSA_N : 0;

  while (c0 < MLDSA_N || c1 < MLDSA_N || c2 < MLDSA_N || c3 < MLDSA_N) {
    bc_keccak_x4_squeeze_blocks(&ctx, buf0, buf1, buf2, buf3, 1);
    if (c0 < MLDSA_N) c0 += rej_eta4(out0->c + c0, MLDSA_N - c0, buf0, sizeof buf0);
    if (c1 < MLDSA_N) c1 += rej_eta4(out1->c + c1, MLDSA_N - c1, buf1, sizeof buf1);
    if (c2 < MLDSA_N) c2 += rej_eta4(out2->c + c2, MLDSA_N - c2, buf2, sizeof buf2);
    if (c3 < MLDSA_N) c3 += rej_eta4(out3->c + c3, MLDSA_N - c3, buf3, sizeof buf3);
  }

  bc_keccak_x4_clear(&ctx);
  bc_volatile_zero(in0, sizeof in0);
  bc_volatile_zero(in1, sizeof in1);
  bc_volatile_zero(in2, sizeof in2);
  bc_volatile_zero(in3, sizeof in3);
  bc_volatile_zero(buf0, sizeof buf0);
  bc_volatile_zero(buf1, sizeof buf1);
  bc_volatile_zero(buf2, sizeof buf2);
  bc_volatile_zero(buf3, sizeof buf3);
}

static void sample_in_ball(mldsa_poly *out, const uint8_t ch[MLDSA_CH_SIZE]) {
  struct bc_keccak_ctx ctx;
  uint8_t buf[BC_KECCAK_RATE_SHAKE256];
  bc_keccak_init(&ctx, BC_KECCAK_RATE_SHAKE256, BC_KECCAK_DOMAIN_SHAKE);
  bc_keccak_absorb(&ctx, ch, MLDSA_CH_SIZE);
  bc_keccak_squeeze(&ctx, buf, sizeof buf);

  uint8_t signs[8];
  memcpy(signs, buf, sizeof signs);
  size_t off = sizeof signs;

  memset(out, 0, sizeof *out);
  for (unsigned i = MLDSA_N - MLDSA_TAU; i < MLDSA_N; i++) {
    uint8_t j = 0;
    do {
      if (off >= sizeof buf) {
        bc_keccak_squeeze(&ctx, buf, sizeof buf);
        off = 0;
      }
      j = buf[off++];
    } while ((unsigned)j > i);
    out->c[i] = out->c[j];
    unsigned bit_idx = i + MLDSA_TAU - MLDSA_N;
    uint8_t bit = (uint8_t)((signs[bit_idx >> 3] >> (bit_idx & 7u)) & 1u);
    out->c[j] = 1 - 2 * (int32_t)bit;
  }
  bc_volatile_zero(buf, sizeof buf);
  bc_keccak_clear(&ctx);
}

static inline void power2_round(int32_t r, uint16_t *t1_out, int32_t *t0_out) {
  uint32_t rr = to_canonical(r);
  uint32_t r1 = (rr + (1u << 12) - 1u) >> 13;
  *t1_out = (uint16_t)r1;
  *t0_out = (int32_t)rr - (int32_t)(r1 << 13);
}

static inline uint8_t high_bits32(uint32_t x) {
  uint32_t r1 = (x + 127u) >> 7;
  r1 = (r1 * 1025u + (1u << 21)) >> 22;
  return (uint8_t)(r1 & 0x0fu);
}

static inline void decompose32(int32_t r, uint8_t *r1_out, int32_t *r0_out) {
  uint32_t x = to_canonical(r);
  uint8_t r1 = high_bits32(x);
  int32_t r0 = (int32_t)x - (int32_t)r1 * (int32_t)(2u * MLDSA_GAMMA2);
  uint32_t gt = (uint32_t)((int32_t)(MLDSA_Q / 2u) - r0) >> 31;
  r0 -= (int32_t)(gt * MLDSA_Q);
  *r1_out = r1;
  *r0_out = r0;
}

static inline uint8_t make_hint32(int32_t ct0, int32_t w_minus_cs2) {
  uint8_t v1 = high_bits32(to_canonical(w_minus_cs2));
  uint8_t r1 = high_bits32(to_canonical(w_minus_cs2 + ct0));
  uint32_t d = (uint32_t)(v1 ^ r1);
  return (uint8_t)((d | (0u - d)) >> 31);
}

static inline uint8_t use_hint32(int32_t r, uint8_t hint) {
  uint8_t r1 = 0;
  int32_t r0 = 0;
  decompose32(r, &r1, &r0);
  if (hint == 1u) {
    if (r0 > 0) {
      r1 = (uint8_t)((r1 + 1u) & 0x0fu);
    } else {
      r1 = (uint8_t)((r1 - 1u) & 0x0fu);
    }
  }
  return r1;
}

static void w1_pack_absorb(struct bc_keccak_ctx *ctx, const mldsa_poly *w) {
  uint8_t buf[MLDSA_N / 2];
  for (size_t i = 0; i < MLDSA_N; i += 2) {
    uint8_t h0 = high_bits32(to_canonical(w->c[i]));
    uint8_t h1 = high_bits32(to_canonical(w->c[i + 1]));
    buf[i >> 1] = (uint8_t)(h0 | (uint8_t)(h1 << 4));
  }
  bc_keccak_absorb(ctx, buf, sizeof buf);
  bc_volatile_zero(buf, sizeof buf);
}

static void bit_pack20(uint8_t out[MLDSA_Z_POLY_BYTES], const mldsa_poly *r) {
  for (size_t i = 0; i < MLDSA_N; i += 2) {
    uint32_t w0 = (uint32_t)((int32_t)MLDSA_GAMMA1 - to_centered(r->c[i]));
    uint32_t w1 = (uint32_t)((int32_t)MLDSA_GAMMA1 - to_centered(r->c[i + 1]));
    size_t p = (i / 2) * 5;
    out[p] = (uint8_t)w0;
    out[p + 1] = (uint8_t)(w0 >> 8);
    out[p + 2] = (uint8_t)((w0 >> 16) | (w1 << 4));
    out[p + 3] = (uint8_t)(w1 >> 4);
    out[p + 4] = (uint8_t)(w1 >> 12);
  }
}

static void bit_unpack20(mldsa_poly *out, const uint8_t in[MLDSA_Z_POLY_BYTES]) {
  for (size_t i = 0; i < MLDSA_N; i += 2) {
    size_t p = (i / 2) * 5;
    uint32_t w0 = ((uint32_t)in[p] | ((uint32_t)in[p + 1] << 8) | ((uint32_t)in[p + 2] << 16)) & 0xfffffu;
    uint32_t w1 = (((uint32_t)in[p + 2] >> 4) | ((uint32_t)in[p + 3] << 4) | ((uint32_t)in[p + 4] << 12)) & 0xfffffu;
    out->c[i] = (int32_t)MLDSA_GAMMA1 - (int32_t)w0;
    out->c[i + 1] = (int32_t)MLDSA_GAMMA1 - (int32_t)w1;
  }
}

static void pk_encode_row(uint8_t out[MLDSA_T1_POLY_BYTES], const uint16_t t1[MLDSA_N]) {
  uint8_t *p = out;
  for (size_t i = 0; i < MLDSA_N; i += 4) {
    uint16_t c0 = t1[i];
    uint16_t c1 = t1[i + 1];
    uint16_t c2 = t1[i + 2];
    uint16_t c3 = t1[i + 3];
    p[0] = (uint8_t)c0;
    p[1] = (uint8_t)((c0 >> 8) | (c1 << 2));
    p[2] = (uint8_t)((c1 >> 6) | (c2 << 4));
    p[3] = (uint8_t)((c2 >> 4) | (c3 << 6));
    p[4] = (uint8_t)(c3 >> 2);
    p += 5;
  }
}

static void pk_decode_row_shifted(mldsa_poly *out, const uint8_t in[MLDSA_T1_POLY_BYTES]) {
  const uint8_t *p = in;
  for (size_t i = 0; i < MLDSA_N; i += 4) {
    uint8_t b0 = p[0], b1 = p[1], b2 = p[2], b3 = p[3], b4 = p[4];
    uint32_t c0 = (uint32_t)b0 | ((uint32_t)(b1 & 0x03u) << 8);
    uint32_t c1 = (uint32_t)(b1 >> 2) | ((uint32_t)(b2 & 0x0fu) << 6);
    uint32_t c2 = (uint32_t)(b2 >> 4) | ((uint32_t)(b3 & 0x3fu) << 4);
    uint32_t c3 = (uint32_t)(b3 >> 6) | ((uint32_t)b4 << 2);
    out->c[i] = (int32_t)(c0 << 13);
    out->c[i + 1] = (int32_t)(c1 << 13);
    out->c[i + 2] = (int32_t)(c2 << 13);
    out->c[i + 3] = (int32_t)(c3 << 13);
    p += 5;
  }
}

static void compute_mu(const uint8_t tr[64], const uint8_t *msg, size_t msg_len, const uint8_t *ctx, size_t ctx_len,
                       uint8_t mu[64]) {
  struct bc_keccak_ctx h;
  uint8_t domain[2] = {0u, (uint8_t)ctx_len};
  bc_keccak_init(&h, BC_KECCAK_RATE_SHAKE256, BC_KECCAK_DOMAIN_SHAKE);
  bc_keccak_absorb(&h, tr, 64);
  bc_keccak_absorb(&h, domain, 2);
  if (ctx_len != 0) bc_keccak_absorb(&h, ctx, ctx_len);
  if (msg_len != 0) bc_keccak_absorb(&h, msg, msg_len);
  bc_keccak_squeeze(&h, mu, 64);
  bc_keccak_clear(&h);
}

static int poly_exceeds_bound(const mldsa_poly *w, uint32_t bound) {
  uint32_t bad = 0;
  for (size_t i = 0; i < MLDSA_N; i++) {
    bad |= ((bound - 1u) - field_inf_norm(w->c[i])) >> 31;
  }
  return (int)(bad & 1u);
}

static int low_bits_exceed_bound(const mldsa_poly *w, uint32_t bound) {
  uint32_t bad = 0;
  for (size_t i = 0; i < MLDSA_N; i++) {
    uint8_t r1 = 0;
    int32_t r0 = 0;
    decompose32(w->c[i], &r1, &r0);
    bad |= ((bound - 1u) - ct_abs_i32(r0)) >> 31;
  }
  return (int)(bad & 1u);
}

/* Stream all 30 matrix A entries in 4-way batches and accumulate A * vec into acc[0..5]. */
static void matrix_a_mul_vec_stream(mldsa_poly acc[MLDSA_K], mldsa_poly batch[4], const uint8_t rho[32],
                                    const mldsa_poly vec[MLDSA_L]) {
  memset(acc, 0, MLDSA_K * sizeof *acc);
  for (uint8_t base = 0; base < 28; base += 4) {
    uint8_t r0 = base / MLDSA_L, s0 = base % MLDSA_L;
    uint8_t r1 = (base + 1) / MLDSA_L, s1 = (base + 1) % MLDSA_L;
    uint8_t r2 = (base + 2) / MLDSA_L, s2 = (base + 2) % MLDSA_L;
    uint8_t r3 = (base + 3) / MLDSA_L, s3 = (base + 3) % MLDSA_L;
    sample_ntt_x4(&batch[0], &batch[1], &batch[2], &batch[3], rho, s0, r0, s1, r1, s2, r2, s3, r3);
    ntt_mul_acc(&acc[r0], &batch[0], &vec[s0]);
    ntt_mul_acc(&acc[r1], &batch[1], &vec[s1]);
    ntt_mul_acc(&acc[r2], &batch[2], &vec[s2]);
    ntt_mul_acc(&acc[r3], &batch[3], &vec[s3]);
  }
  sample_ntt_pair(&batch[0], &batch[1], rho, 3, 5, 4, 5);
  ntt_mul_acc(&acc[5], &batch[0], &vec[3]);
  ntt_mul_acc(&acc[5], &batch[1], &vec[4]);
}

struct mldsa65_pub_ws {
  mldsa_poly s1[MLDSA_L];
  mldsa_poly s2[MLDSA_K];
  mldsa_poly acc[MLDSA_K];
  mldsa_poly a_batch[4];
  uint16_t t1_row[MLDSA_N];
  uint8_t rho[32];
  uint8_t rho_prime[64];
};

struct mldsa65_ws {
  mldsa_poly a[MLDSA_K][MLDSA_L];
  mldsa_poly s1[MLDSA_L];
  mldsa_poly s2[MLDSA_K];
  mldsa_poly t0[MLDSA_K];
  mldsa_poly yz[MLDSA_L];
  mldsa_poly y_hat[MLDSA_L];
  mldsa_poly w[MLDSA_K];
  mldsa_poly c_hat;
  mldsa_poly tmp;
  uint16_t t1_row[MLDSA_N];
  uint8_t h_bits[MLDSA_K][MLDSA_N];
  uint8_t pk[MLDSA_PK_SIZE];
  uint8_t tr[64];
  uint8_t key_k[32];
  uint8_t rho[32];
  uint8_t rho_prime[64];
  uint8_t y_buf[4][MLDSA_Y_BLOCKS * BC_KECCAK_RATE_SHAKE256];
};

static void mldsa65_expand_key(struct mldsa65_ws *ws, const uint8_t seed[MLDSA_SEED_SIZE]) {
  struct bc_keccak_ctx xi;
  uint8_t dims[2] = {MLDSA_K, MLDSA_L};
  bc_keccak_init(&xi, BC_KECCAK_RATE_SHAKE256, BC_KECCAK_DOMAIN_SHAKE);
  bc_keccak_absorb(&xi, seed, MLDSA_SEED_SIZE);
  bc_keccak_absorb(&xi, dims, 2);
  bc_keccak_squeeze(&xi, ws->rho, 32);
  bc_keccak_squeeze(&xi, ws->rho_prime, 64);
  bc_keccak_squeeze(&xi, ws->key_k, 32);
  bc_keccak_clear(&xi);

  /* Sample all 30 matrix A entries in 7 x4 batches + 2 singletons. */
  mldsa_poly *a_flat = &ws->a[0][0];
  for (uint8_t base = 0; base < 28; base += 4) {
    uint8_t r0 = base / MLDSA_L, s0 = base % MLDSA_L;
    uint8_t r1 = (base + 1) / MLDSA_L, s1 = (base + 1) % MLDSA_L;
    uint8_t r2 = (base + 2) / MLDSA_L, s2 = (base + 2) % MLDSA_L;
    uint8_t r3 = (base + 3) / MLDSA_L, s3 = (base + 3) % MLDSA_L;
    sample_ntt_x4(&a_flat[base], &a_flat[base + 1], &a_flat[base + 2], &a_flat[base + 3], ws->rho, s0, r0, s1, r1, s2, r2,
                  s3, r3);
  }
  sample_ntt_pair(&ws->a[5][3], &ws->a[5][4], ws->rho, 3, 5, 4, 5);

  /* Sample s1[0..4] and s2[0..5] (11 polys) in 3 x4 batches. */
  sample_bounded_eta4_x4(&ws->s1[0], &ws->s1[1], &ws->s1[2], &ws->s1[3], ws->rho_prime, 0, 1, 2, 3);
  sample_bounded_eta4_x4(&ws->s1[4], &ws->s2[0], &ws->s2[1], &ws->s2[2], ws->rho_prime, 4, 5, 6, 7);
  sample_bounded_eta4_x4(&ws->s2[3], &ws->s2[4], &ws->s2[5], NULL, ws->rho_prime, 8, 9, 10, 0);

  for (size_t r = 0; r < MLDSA_L; r++) ntt_forward(&ws->s1[r]);

  memcpy(ws->pk, ws->rho, 32);
  for (size_t i = 0; i < MLDSA_K; i++) {
    ntt_inner5(&ws->tmp, ws->a[i], ws->s1);
    ntt_inverse(&ws->tmp);
    poly_add_inplace(&ws->tmp, &ws->s2[i]);
    for (size_t j = 0; j < MLDSA_N; j++) {
      power2_round(ws->tmp.c[j], &ws->t1_row[j], &ws->t0[i].c[j]);
    }
    pk_encode_row(ws->pk + 32 + i * MLDSA_T1_POLY_BYTES, ws->t1_row);
    ntt_forward(&ws->s2[i]);
    ntt_forward(&ws->t0[i]);
  }

  bc_shake256_raw(ws->pk, MLDSA_PK_SIZE, ws->tr, 64);
}

int bc_mldsa65_public(const uint8_t *seed, size_t seed_len, uint8_t *pk, size_t pk_len) {
  if (seed == NULL || pk == NULL || seed_len != MLDSA_SEED_SIZE || pk_len != MLDSA_PK_SIZE) return BC_ERR_INVALID;
  struct mldsa65_pub_ws *ws = (struct mldsa65_pub_ws *)bc_pq_alloc_uninit(sizeof *ws, _Alignof(struct mldsa65_pub_ws));
  if (ws == NULL) return BC_ERR_FAILED;

  struct bc_keccak_ctx xi;
  uint8_t dims[2] = {MLDSA_K, MLDSA_L};
  bc_keccak_init(&xi, BC_KECCAK_RATE_SHAKE256, BC_KECCAK_DOMAIN_SHAKE);
  bc_keccak_absorb(&xi, seed, MLDSA_SEED_SIZE);
  bc_keccak_absorb(&xi, dims, 2);
  bc_keccak_squeeze(&xi, ws->rho, 32);
  bc_keccak_squeeze(&xi, ws->rho_prime, 64);
  bc_keccak_clear(&xi);

  sample_bounded_eta4_x4(&ws->s1[0], &ws->s1[1], &ws->s1[2], &ws->s1[3], ws->rho_prime, 0, 1, 2, 3);
  sample_bounded_eta4_x4(&ws->s1[4], &ws->s2[0], &ws->s2[1], &ws->s2[2], ws->rho_prime, 4, 5, 6, 7);
  sample_bounded_eta4_x4(&ws->s2[3], &ws->s2[4], &ws->s2[5], NULL, ws->rho_prime, 8, 9, 10, 0);

  for (size_t r = 0; r < MLDSA_L; r++) ntt_forward(&ws->s1[r]);
  matrix_a_mul_vec_stream(ws->acc, ws->a_batch, ws->rho, ws->s1);

  memcpy(pk, ws->rho, 32);
  for (uint8_t i = 0; i < MLDSA_K; i++) {
    for (size_t j = 0; j < MLDSA_N; j++) ws->acc[i].c[j] = reduce32(ws->acc[i].c[j]);
    ntt_inverse(&ws->acc[i]);
    poly_add_inplace(&ws->acc[i], &ws->s2[i]);
    for (size_t j = 0; j < MLDSA_N; j++) {
      int32_t unused_t0 = 0;
      power2_round(ws->acc[i].c[j], &ws->t1_row[j], &unused_t0);
    }
    pk_encode_row(pk + 32 + (size_t)i * MLDSA_T1_POLY_BYTES, ws->t1_row);
  }

  bc_pq_free(ws, sizeof *ws);
  return BC_OK;
}

static void expand_mask_y(struct mldsa65_ws *ws, const uint8_t nonce[64], uint16_t kappa) {
  /* Batch y[0..3] in 4-way SHAKE256 (5 blocks each) and y[4] single-lane. */
  struct bc_keccak_x4_ctx x4;
  uint8_t in0[66], in1[66], in2[66], in3[66];
  memcpy(in0, nonce, 64);
  memcpy(in1, nonce, 64);
  memcpy(in2, nonce, 64);
  memcpy(in3, nonce, 64);
  in0[64] = (uint8_t)(kappa & 0xffu);
  in0[65] = (uint8_t)(kappa >> 8);
  in1[64] = (uint8_t)((kappa + 1u) & 0xffu);
  in1[65] = (uint8_t)((kappa + 1u) >> 8);
  in2[64] = (uint8_t)((kappa + 2u) & 0xffu);
  in2[65] = (uint8_t)((kappa + 2u) >> 8);
  in3[64] = (uint8_t)((kappa + 3u) & 0xffu);
  in3[65] = (uint8_t)((kappa + 3u) >> 8);

  bc_keccak_x4_absorb_once(&x4, BC_KECCAK_RATE_SHAKE256, BC_KECCAK_DOMAIN_SHAKE, in0, in1, in2, in3, 66);
  bc_keccak_x4_squeeze_blocks(&x4, ws->y_buf[0], ws->y_buf[1], ws->y_buf[2], ws->y_buf[3], MLDSA_Y_BLOCKS);
  bc_keccak_x4_clear(&x4);

  for (size_t r = 0; r < 4; r++) {
    bit_unpack20(&ws->yz[r], ws->y_buf[r]);
    ws->y_hat[r] = ws->yz[r];
    ntt_forward(&ws->y_hat[r]);
  }

  /* y[4] single-lane. */
  struct bc_keccak_ctx h;
  in0[64] = (uint8_t)((kappa + 4u) & 0xffu);
  in0[65] = (uint8_t)((kappa + 4u) >> 8);
  bc_keccak_init(&h, BC_KECCAK_RATE_SHAKE256, BC_KECCAK_DOMAIN_SHAKE);
  bc_keccak_absorb(&h, in0, 66);
  bc_keccak_squeeze(&h, ws->y_buf[0], MLDSA_Z_POLY_BYTES);
  bc_keccak_clear(&h);
  bit_unpack20(&ws->yz[4], ws->y_buf[0]);
  ws->y_hat[4] = ws->yz[4];
  ntt_forward(&ws->y_hat[4]);

  bc_volatile_zero(in0, sizeof in0);
  bc_volatile_zero(in1, sizeof in1);
  bc_volatile_zero(in2, sizeof in2);
  bc_volatile_zero(in3, sizeof in3);
}

int bc_mldsa65_sign(const uint8_t *seed, size_t seed_len, const uint8_t *msg, size_t msg_len, const uint8_t *ctx,
                    size_t ctx_len, const uint8_t *rnd, size_t rnd_len, uint8_t *sig, size_t sig_len) {
  if (seed == NULL || rnd == NULL || sig == NULL || (msg_len != 0 && msg == NULL) || (ctx_len != 0 && ctx == NULL) ||
      seed_len != MLDSA_SEED_SIZE || ctx_len > MLDSA_MAX_CTX_LEN || rnd_len != 32 || sig_len != MLDSA_SIG_SIZE) {
    return BC_ERR_INVALID;
  }
  struct mldsa65_ws *ws = (struct mldsa65_ws *)bc_pq_alloc_uninit(sizeof *ws, _Alignof(struct mldsa65_ws));
  if (ws == NULL) return BC_ERR_FAILED;

  mldsa65_expand_key(ws, seed);

  uint8_t mu[64];
  compute_mu(ws->tr, msg, msg_len, ctx, ctx_len, mu);

  struct bc_keccak_ctx h;
  uint8_t nonce[64];
  bc_keccak_init(&h, BC_KECCAK_RATE_SHAKE256, BC_KECCAK_DOMAIN_SHAKE);
  bc_keccak_absorb(&h, ws->key_k, 32);
  bc_keccak_absorb(&h, rnd, 32);
  bc_keccak_absorb(&h, mu, 64);
  bc_keccak_squeeze(&h, nonce, sizeof nonce);
  bc_keccak_clear(&h);

  const uint32_t gamma1_minus_beta = MLDSA_GAMMA1 - MLDSA_BETA;
  const uint32_t gamma2_minus_beta = MLDSA_GAMMA2 - MLDSA_BETA;

  uint8_t ch[MLDSA_CH_SIZE] = {0};
  uint16_t kappa = 0;
  for (;;) {
    if (kappa > 65535u - MLDSA_L) {
      bc_volatile_zero(ch, sizeof ch);
      bc_volatile_zero(mu, sizeof mu);
      bc_volatile_zero(nonce, sizeof nonce);
      bc_pq_free(ws, sizeof *ws);
      bc_volatile_zero(sig, sig_len);
      return BC_ERR_FAILED;
    }

    expand_mask_y(ws, nonce, kappa);
    kappa = (uint16_t)(kappa + MLDSA_L);

    bc_keccak_init(&h, BC_KECCAK_RATE_SHAKE256, BC_KECCAK_DOMAIN_SHAKE);
    bc_keccak_absorb(&h, mu, sizeof mu);
    for (size_t i = 0; i < MLDSA_K; i++) {
      ntt_inner5(&ws->w[i], ws->a[i], ws->y_hat);
      ntt_inverse(&ws->w[i]);
      w1_pack_absorb(&h, &ws->w[i]);
    }
    bc_keccak_squeeze(&h, ch, sizeof ch);
    bc_keccak_clear(&h);

    sample_in_ball(&ws->c_hat, ch);
    ntt_forward(&ws->c_hat);

    int rejected = 0;
    for (size_t i = 0; i < MLDSA_L; i++) {
      ntt_mul(&ws->tmp, &ws->c_hat, &ws->s1[i]);
      ntt_inverse(&ws->tmp);
      poly_add_inplace(&ws->yz[i], &ws->tmp);
      rejected |= poly_exceeds_bound(&ws->yz[i], gamma1_minus_beta);
    }
    if (rejected) continue;

    for (size_t i = 0; i < MLDSA_K; i++) {
      ntt_mul(&ws->tmp, &ws->c_hat, &ws->s2[i]);
      ntt_inverse(&ws->tmp);
      poly_sub_inplace(&ws->w[i], &ws->tmp);
      rejected |= low_bits_exceed_bound(&ws->w[i], gamma2_minus_beta);
    }
    if (rejected) continue;

    unsigned hint_count = 0;
    for (size_t i = 0; i < MLDSA_K; i++) {
      ntt_mul(&ws->tmp, &ws->c_hat, &ws->t0[i]);
      ntt_inverse(&ws->tmp);
      rejected |= poly_exceeds_bound(&ws->tmp, MLDSA_GAMMA2);
      for (size_t j = 0; j < MLDSA_N; j++) {
        uint8_t hb = make_hint32(ws->tmp.c[j], ws->w[i].c[j]);
        ws->h_bits[i][j] = hb;
        hint_count += hb;
      }
    }
    if (rejected || hint_count > MLDSA_OMEGA) continue;

    /* Encode signature: ch[48] || z[5 * 640] || hint[55 + 6]. */
    memcpy(sig, ch, MLDSA_CH_SIZE);
    uint8_t *p = sig + MLDSA_CH_SIZE;
    for (size_t i = 0; i < MLDSA_L; i++) {
      bit_pack20(p, &ws->yz[i]);
      p += MLDSA_Z_POLY_BYTES;
    }
    memset(p, 0, MLDSA_OMEGA + MLDSA_K);
    uint8_t idx = 0;
    for (size_t i = 0; i < MLDSA_K; i++) {
      for (size_t j = 0; j < MLDSA_N; j++) {
        if (ws->h_bits[i][j] != 0) p[idx++] = (uint8_t)j;
      }
      p[MLDSA_OMEGA + i] = idx;
    }
    break;
  }

  bc_volatile_zero(ch, sizeof ch);
  bc_volatile_zero(mu, sizeof mu);
  bc_volatile_zero(nonce, sizeof nonce);
  bc_pq_free(ws, sizeof *ws);
  return BC_OK;
}

struct mldsa65_verify_ws {
  mldsa_poly z[MLDSA_L];
  mldsa_poly acc[MLDSA_K];
  mldsa_poly a_batch[4];
  mldsa_poly c_hat;
  mldsa_poly t1_hat;
  mldsa_poly tmp;
  uint8_t h_bits[MLDSA_K][MLDSA_N];
  uint8_t rho[32];
  uint8_t tr[64];
  uint8_t mu[64];
};

int bc_mldsa65_verify(const uint8_t *pk, size_t pk_len, const uint8_t *msg, size_t msg_len, const uint8_t *ctx,
                      size_t ctx_len, const uint8_t *sig, size_t sig_len) {
  if (pk == NULL || sig == NULL || (msg_len != 0 && msg == NULL) || (ctx_len != 0 && ctx == NULL) ||
      pk_len != MLDSA_PK_SIZE || ctx_len > MLDSA_MAX_CTX_LEN || sig_len != MLDSA_SIG_SIZE) {
    return BC_ERR_INVALID;
  }
  struct mldsa65_verify_ws *ws =
      (struct mldsa65_verify_ws *)bc_pq_alloc_uninit(sizeof *ws, _Alignof(struct mldsa65_verify_ws));
  if (ws == NULL) return BC_ERR_FAILED;

  const uint8_t *ch = sig;
  const uint8_t *p = sig + MLDSA_CH_SIZE;
  const uint32_t gamma1_minus_beta = MLDSA_GAMMA1 - MLDSA_BETA;
  for (size_t i = 0; i < MLDSA_L; i++) {
    bit_unpack20(&ws->z[i], p);
    p += MLDSA_Z_POLY_BYTES;
    if (poly_exceeds_bound(&ws->z[i], gamma1_minus_beta)) {
      bc_pq_free(ws, sizeof *ws);
      return BC_ERR_REFUSED;
    }
    ntt_forward(&ws->z[i]);
  }

  /* Strict FIPS 204 HintBitUnpack. */
  memset(ws->h_bits, 0, sizeof ws->h_bits);
  uint8_t idx = 0;
  for (size_t i = 0; i < MLDSA_K; i++) {
    uint8_t limit = p[MLDSA_OMEGA + i];
    if (limit < idx || limit > MLDSA_OMEGA) {
      bc_pq_free(ws, sizeof *ws);
      return BC_ERR_REFUSED;
    }
    uint8_t first = idx;
    while (idx < limit) {
      if (idx > first && p[idx - 1] >= p[idx]) {
        bc_pq_free(ws, sizeof *ws);
        return BC_ERR_REFUSED;
      }
      ws->h_bits[i][p[idx]] = 1u;
      idx++;
    }
  }
  for (size_t i = idx; i < MLDSA_OMEGA; i++) {
    if (p[i] != 0) {
      bc_pq_free(ws, sizeof *ws);
      return BC_ERR_REFUSED;
    }
  }

  memcpy(ws->rho, pk, 32);
  bc_shake256_raw(pk, MLDSA_PK_SIZE, ws->tr, 64);
  compute_mu(ws->tr, msg, msg_len, ctx, ctx_len, ws->mu);

  sample_in_ball(&ws->c_hat, ch);
  ntt_forward(&ws->c_hat);

  matrix_a_mul_vec_stream(ws->acc, ws->a_batch, ws->rho, ws->z);

  struct bc_keccak_ctx h;
  bc_keccak_init(&h, BC_KECCAK_RATE_SHAKE256, BC_KECCAK_DOMAIN_SHAKE);
  bc_keccak_absorb(&h, ws->mu, sizeof ws->mu);

  for (uint8_t i = 0; i < MLDSA_K; i++) {
    pk_decode_row_shifted(&ws->t1_hat, pk + 32 + (size_t)i * MLDSA_T1_POLY_BYTES);
    ntt_forward(&ws->t1_hat);
    ntt_mul(&ws->tmp, &ws->c_hat, &ws->t1_hat);
    for (size_t j = 0; j < MLDSA_N; j++) {
      ws->acc[i].c[j] = reduce32(ws->acc[i].c[j] - ws->tmp.c[j]);
    }
    ntt_inverse(&ws->acc[i]);

    uint8_t w1_buf[MLDSA_N / 2];
    for (size_t j = 0; j < MLDSA_N; j += 2) {
      uint8_t h0 = use_hint32(ws->acc[i].c[j], ws->h_bits[i][j]);
      uint8_t h1 = use_hint32(ws->acc[i].c[j + 1], ws->h_bits[i][j + 1]);
      w1_buf[j >> 1] = (uint8_t)(h0 | (uint8_t)(h1 << 4));
    }
    bc_keccak_absorb(&h, w1_buf, sizeof w1_buf);
    bc_volatile_zero(w1_buf, sizeof w1_buf);
  }

  uint8_t computed_ch[MLDSA_CH_SIZE];
  bc_keccak_squeeze(&h, computed_ch, sizeof computed_ch);
  bc_keccak_clear(&h);

  uint8_t diff = 0;
  for (size_t i = 0; i < MLDSA_CH_SIZE; i++) diff |= (uint8_t)(ch[i] ^ computed_ch[i]);
  bc_pq_free(ws, sizeof *ws);
  return diff == 0 ? BC_OK : BC_ERR_REFUSED;
}
