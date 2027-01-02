/* Portable ISO C11 + runtime-dispatched SIMD dispatch for vendored BLAKE3 1.8.9.
 *
 * Avoids GNU inline assembly (cpuid/xgetbv) so blood-crypto compiles cleanly
 * inside Blood's -fno-gnu-inline-asm FFI sandbox on every architecture and
 * wasm32-unknown-unknown.
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "../blake3/blake3_impl.h"
#include "api.h"

#if defined(__x86_64__) && !defined(__wasm__) && !defined(_WIN32) && (defined(__clang__) || defined(__GNUC__))
#define BC_BLAKE3_X86_SIMD 1
#include <immintrin.h>
#else
#define BC_BLAKE3_X86_SIMD 0
#endif

#if defined(__aarch64__) && !defined(__ARM_BIG_ENDIAN) && !defined(__wasm__)
#define BC_BLAKE3_NEON 1
#include <arm_neon.h>
#else
#define BC_BLAKE3_NEON 0
#endif

#if BC_BLAKE3_X86_SIMD
/* -------------------------------------------------------------------------
 * SSE4.1 single-block compression (4-wide row SIMD)
 * ------------------------------------------------------------------------- */
__attribute__((target("sse4.1")))
static inline __m128i rotr16_128(__m128i x, __m128i shuf16) { return _mm_shuffle_epi8(x, shuf16); }

__attribute__((target("sse4.1")))
static inline __m128i rotr8_128(__m128i x, __m128i shuf8) { return _mm_shuffle_epi8(x, shuf8); }

__attribute__((target("sse4.1")))
static inline __m128i rotr12_128(__m128i x) { return _mm_xor_si128(_mm_srli_epi32(x, 12), _mm_slli_epi32(x, 20)); }

__attribute__((target("sse4.1")))
static inline __m128i rotr7_128(__m128i x) { return _mm_xor_si128(_mm_srli_epi32(x, 7), _mm_slli_epi32(x, 25)); }

#define SHUF4_128(a, b, i0, i1, i2, i3) \
  _mm_castps_si128(_mm_shuffle_ps(_mm_castsi128_ps(a), _mm_castsi128_ps(b), _MM_SHUFFLE(i3, i2, i1, i0)))

__attribute__((target("sse4.1")))
static inline void sse41_round_vecs(__m128i *row0, __m128i *row1, __m128i *row2, __m128i *row3, __m128i m0, __m128i m1,
                                    __m128i m2, __m128i m3, __m128i shuf16, __m128i shuf8) {
  __m128i r0 = *row0, r1 = *row1, r2 = *row2, r3 = *row3;

  /* Column step */
  __m128i mx = SHUF4_128(m0, m1, 0, 2, 0, 2);
  __m128i my = SHUF4_128(m0, m1, 1, 3, 1, 3);
  r0 = _mm_add_epi32(_mm_add_epi32(r0, r1), mx);
  r3 = rotr16_128(_mm_xor_si128(r3, r0), shuf16);
  r2 = _mm_add_epi32(r2, r3);
  r1 = rotr12_128(_mm_xor_si128(r1, r2));
  r0 = _mm_add_epi32(_mm_add_epi32(r0, r1), my);
  r3 = rotr8_128(_mm_xor_si128(r3, r0), shuf8);
  r2 = _mm_add_epi32(r2, r3);
  r1 = rotr7_128(_mm_xor_si128(r1, r2));

  /* Diagonalize */
  r1 = _mm_shuffle_epi32(r1, _MM_SHUFFLE(0, 3, 2, 1));
  r2 = _mm_shuffle_epi32(r2, _MM_SHUFFLE(1, 0, 3, 2));
  r3 = _mm_shuffle_epi32(r3, _MM_SHUFFLE(2, 1, 0, 3));

  /* Diagonal step */
  mx = SHUF4_128(m2, m3, 0, 2, 0, 2);
  my = SHUF4_128(m2, m3, 1, 3, 1, 3);
  r0 = _mm_add_epi32(_mm_add_epi32(r0, r1), mx);
  r3 = rotr16_128(_mm_xor_si128(r3, r0), shuf16);
  r2 = _mm_add_epi32(r2, r3);
  r1 = rotr12_128(_mm_xor_si128(r1, r2));
  r0 = _mm_add_epi32(_mm_add_epi32(r0, r1), my);
  r3 = rotr8_128(_mm_xor_si128(r3, r0), shuf8);
  r2 = _mm_add_epi32(r2, r3);
  r1 = rotr7_128(_mm_xor_si128(r1, r2));

  /* Undiagonalize */
  r1 = _mm_shuffle_epi32(r1, _MM_SHUFFLE(2, 1, 0, 3));
  r2 = _mm_shuffle_epi32(r2, _MM_SHUFFLE(1, 0, 3, 2));
  r3 = _mm_shuffle_epi32(r3, _MM_SHUFFLE(0, 3, 2, 1));

  *row0 = r0;
  *row1 = r1;
  *row2 = r2;
  *row3 = r3;
}

__attribute__((target("sse4.1")))
static inline void sse41_permute_msg(__m128i *pm0, __m128i *pm1, __m128i *pm2, __m128i *pm3) {
  __m128i m0 = *pm0, m1 = *pm1, m2 = *pm2, m3 = *pm3;
  __m128i u0 = _mm_unpacklo_epi32(m0, m1);
  __m128i u1 = _mm_unpackhi_epi32(m0, m1);
  __m128i u2 = _mm_unpacklo_epi32(m2, m3);
  __m128i u3 = _mm_unpackhi_epi32(m2, m3);
  __m128i w0 = SHUF4_128(u1, u3, 2, 3, 0, 2);
  __m128i w_lo = SHUF4_128(u1, u0, 3, 2, 0, 1);
  __m128i w_hi = SHUF4_128(u0, u2, 1, 2, 3, 1);
  __m128i w2 = SHUF4_128(u0, u3, 2, 3, 2, 0);
  __m128i w3 = SHUF4_128(u2, u0, 1, 0, 3, 2);
  __m128i w4 = SHUF4_128(u2, u3, 2, 0, 1, 3);
  __m128i w5 = SHUF4_128(u3, u2, 3, 1, 0, 2);
  *pm0 = SHUF4_128(u1, w0, 0, 1, 0, 2);
  *pm1 = SHUF4_128(w_lo, w_hi, 0, 2, 0, 2);
  *pm2 = SHUF4_128(w2, w3, 0, 2, 0, 2);
  *pm3 = SHUF4_128(w4, w5, 0, 2, 0, 2);
}

__attribute__((target("sse4.1")))
static void compress_pre_sse41(__m128i rows[4], const uint32_t cv[8], const uint8_t block[BLAKE3_BLOCK_LEN],
                               uint8_t block_len, uint64_t counter, uint8_t flags) {
  __m128i m0 = _mm_loadu_si128((const __m128i *)(block + 0));
  __m128i m1 = _mm_loadu_si128((const __m128i *)(block + 16));
  __m128i m2 = _mm_loadu_si128((const __m128i *)(block + 32));
  __m128i m3 = _mm_loadu_si128((const __m128i *)(block + 48));
  const __m128i shuf16 = _mm_setr_epi8(2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13);
  const __m128i shuf8 = _mm_setr_epi8(1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12);

  __m128i r0 = _mm_loadu_si128((const __m128i *)(cv + 0));
  __m128i r1 = _mm_loadu_si128((const __m128i *)(cv + 4));
  __m128i r2 = _mm_setr_epi32((int)IV[0], (int)IV[1], (int)IV[2], (int)IV[3]);
  __m128i r3 = _mm_setr_epi32((int)counter_low(counter), (int)counter_high(counter), (int)block_len, (int)flags);

  sse41_round_vecs(&r0, &r1, &r2, &r3, m0, m1, m2, m3, shuf16, shuf8);
  sse41_permute_msg(&m0, &m1, &m2, &m3);
  sse41_round_vecs(&r0, &r1, &r2, &r3, m0, m1, m2, m3, shuf16, shuf8);
  sse41_permute_msg(&m0, &m1, &m2, &m3);
  sse41_round_vecs(&r0, &r1, &r2, &r3, m0, m1, m2, m3, shuf16, shuf8);
  sse41_permute_msg(&m0, &m1, &m2, &m3);
  sse41_round_vecs(&r0, &r1, &r2, &r3, m0, m1, m2, m3, shuf16, shuf8);
  sse41_permute_msg(&m0, &m1, &m2, &m3);
  sse41_round_vecs(&r0, &r1, &r2, &r3, m0, m1, m2, m3, shuf16, shuf8);
  sse41_permute_msg(&m0, &m1, &m2, &m3);
  sse41_round_vecs(&r0, &r1, &r2, &r3, m0, m1, m2, m3, shuf16, shuf8);
  sse41_permute_msg(&m0, &m1, &m2, &m3);
  sse41_round_vecs(&r0, &r1, &r2, &r3, m0, m1, m2, m3, shuf16, shuf8);
  rows[0] = r0;
  rows[1] = r1;
  rows[2] = r2;
  rows[3] = r3;
}

__attribute__((target("sse4.1")))
static void compress_in_place_sse41(uint32_t cv[8], const uint8_t block[BLAKE3_BLOCK_LEN], uint8_t block_len,
                                    uint64_t counter, uint8_t flags) {
  __m128i rows[4];
  compress_pre_sse41(rows, cv, block, block_len, counter, flags);
  _mm_storeu_si128((__m128i *)(cv + 0), _mm_xor_si128(rows[0], rows[2]));
  _mm_storeu_si128((__m128i *)(cv + 4), _mm_xor_si128(rows[1], rows[3]));
}

__attribute__((target("sse4.1")))
static void compress_xof_sse41(const uint32_t cv[8], const uint8_t block[BLAKE3_BLOCK_LEN], uint8_t block_len,
                               uint64_t counter, uint8_t flags, uint8_t out[64]) {
  __m128i rows[4];
  compress_pre_sse41(rows, cv, block, block_len, counter, flags);
  __m128i cv0 = _mm_loadu_si128((const __m128i *)(cv + 0));
  __m128i cv1 = _mm_loadu_si128((const __m128i *)(cv + 4));
  _mm_storeu_si128((__m128i *)(out + 0), _mm_xor_si128(rows[0], rows[2]));
  _mm_storeu_si128((__m128i *)(out + 16), _mm_xor_si128(rows[1], rows[3]));
  _mm_storeu_si128((__m128i *)(out + 32), _mm_xor_si128(rows[2], cv0));
  _mm_storeu_si128((__m128i *)(out + 48), _mm_xor_si128(rows[3], cv1));
}

/* -------------------------------------------------------------------------
 * 4-way SSE4.1 parallel chunk/parent hashing
 * ------------------------------------------------------------------------- */
#define G4_SSE(v, a, b, c, d, x, y, s16, s8)                             \
  do {                                                                   \
    (v)[a] = _mm_add_epi32(_mm_add_epi32((v)[a], (v)[b]), (x));          \
    (v)[d] = rotr16_128(_mm_xor_si128((v)[d], (v)[a]), (s16));           \
    (v)[c] = _mm_add_epi32((v)[c], (v)[d]);                              \
    (v)[b] = rotr12_128(_mm_xor_si128((v)[b], (v)[c]));                  \
    (v)[a] = _mm_add_epi32(_mm_add_epi32((v)[a], (v)[b]), (y));          \
    (v)[d] = rotr8_128(_mm_xor_si128((v)[d], (v)[a]), (s8));             \
    (v)[c] = _mm_add_epi32((v)[c], (v)[d]);                              \
    (v)[b] = rotr7_128(_mm_xor_si128((v)[b], (v)[c]));                   \
  } while (0)

__attribute__((target("sse4.1")))
static void hash4_sse41(const uint8_t *const inputs[4], size_t blocks, const uint32_t key[8], uint64_t counter,
                        bool increment_counter, uint8_t flags, uint8_t flags_start, uint8_t flags_end, uint8_t *out) {
  const __m128i shuf16 = _mm_setr_epi8(2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13);
  const __m128i shuf8 = _mm_setr_epi8(1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12);

  __m128i h[8];
  for (size_t i = 0; i < 8; i++) h[i] = _mm_set1_epi32((int)key[i]);

  uint64_t c0 = counter;
  uint64_t c1 = increment_counter ? counter + 1 : counter;
  uint64_t c2 = increment_counter ? counter + 2 : counter;
  uint64_t c3 = increment_counter ? counter + 3 : counter;
  __m128i ctr_lo = _mm_setr_epi32((int)counter_low(c0), (int)counter_low(c1), (int)counter_low(c2), (int)counter_low(c3));
  __m128i ctr_hi =
      _mm_setr_epi32((int)counter_high(c0), (int)counter_high(c1), (int)counter_high(c2), (int)counter_high(c3));
  __m128i blen = _mm_set1_epi32(BLAKE3_BLOCK_LEN);

  for (size_t blk = 0; blk < blocks; blk++) {
    uint8_t bflags = flags;
    if (blk == 0) bflags |= flags_start;
    if (blk + 1 == blocks) bflags |= flags_end;

    __m128i m[16];
    size_t off = blk * BLAKE3_BLOCK_LEN;
    for (size_t q = 0; q < 4; q++) {
      __m128i r0 = _mm_loadu_si128((const __m128i *)(inputs[0] + off + q * 16));
      __m128i r1 = _mm_loadu_si128((const __m128i *)(inputs[1] + off + q * 16));
      __m128i r2 = _mm_loadu_si128((const __m128i *)(inputs[2] + off + q * 16));
      __m128i r3 = _mm_loadu_si128((const __m128i *)(inputs[3] + off + q * 16));
      __m128i t0 = _mm_unpacklo_epi32(r0, r1);
      __m128i t1 = _mm_unpackhi_epi32(r0, r1);
      __m128i t2 = _mm_unpacklo_epi32(r2, r3);
      __m128i t3 = _mm_unpackhi_epi32(r2, r3);
      m[q * 4 + 0] = _mm_unpacklo_epi64(t0, t2);
      m[q * 4 + 1] = _mm_unpackhi_epi64(t0, t2);
      m[q * 4 + 2] = _mm_unpacklo_epi64(t1, t3);
      m[q * 4 + 3] = _mm_unpackhi_epi64(t1, t3);
    }

    __m128i v[16];
    for (size_t i = 0; i < 8; i++) v[i] = h[i];
    v[8] = _mm_set1_epi32((int)IV[0]);
    v[9] = _mm_set1_epi32((int)IV[1]);
    v[10] = _mm_set1_epi32((int)IV[2]);
    v[11] = _mm_set1_epi32((int)IV[3]);
    v[12] = ctr_lo;
    v[13] = ctr_hi;
    v[14] = blen;
    v[15] = _mm_set1_epi32((int)bflags);

    for (size_t round = 0; round < 7; round++) {
      const uint8_t *s = MSG_SCHEDULE[round];
      G4_SSE(v, 0, 4, 8, 12, m[s[0]], m[s[1]], shuf16, shuf8);
      G4_SSE(v, 1, 5, 9, 13, m[s[2]], m[s[3]], shuf16, shuf8);
      G4_SSE(v, 2, 6, 10, 14, m[s[4]], m[s[5]], shuf16, shuf8);
      G4_SSE(v, 3, 7, 11, 15, m[s[6]], m[s[7]], shuf16, shuf8);
      G4_SSE(v, 0, 5, 10, 15, m[s[8]], m[s[9]], shuf16, shuf8);
      G4_SSE(v, 1, 6, 11, 12, m[s[10]], m[s[11]], shuf16, shuf8);
      G4_SSE(v, 2, 7, 8, 13, m[s[12]], m[s[13]], shuf16, shuf8);
      G4_SSE(v, 3, 4, 9, 14, m[s[14]], m[s[15]], shuf16, shuf8);
    }

    for (size_t i = 0; i < 8; i++) h[i] = _mm_xor_si128(v[i], v[i + 8]);
  }

  for (size_t q = 0; q < 2; q++) {
    __m128i t0 = _mm_unpacklo_epi32(h[q * 4 + 0], h[q * 4 + 1]);
    __m128i t1 = _mm_unpackhi_epi32(h[q * 4 + 0], h[q * 4 + 1]);
    __m128i t2 = _mm_unpacklo_epi32(h[q * 4 + 2], h[q * 4 + 3]);
    __m128i t3 = _mm_unpackhi_epi32(h[q * 4 + 2], h[q * 4 + 3]);
    _mm_storeu_si128((__m128i *)(out + 0 * 32 + q * 16), _mm_unpacklo_epi64(t0, t2));
    _mm_storeu_si128((__m128i *)(out + 1 * 32 + q * 16), _mm_unpackhi_epi64(t0, t2));
    _mm_storeu_si128((__m128i *)(out + 2 * 32 + q * 16), _mm_unpacklo_epi64(t1, t3));
    _mm_storeu_si128((__m128i *)(out + 3 * 32 + q * 16), _mm_unpackhi_epi64(t1, t3));
  }
}

/* -------------------------------------------------------------------------
 * 8-way AVX2 parallel chunk/parent hashing
 * ------------------------------------------------------------------------- */
__attribute__((target("avx2")))
static inline __m256i rotr16_256(__m256i x, __m256i shuf16) { return _mm256_shuffle_epi8(x, shuf16); }

__attribute__((target("avx2")))
static inline __m256i rotr8_256(__m256i x, __m256i shuf8) { return _mm256_shuffle_epi8(x, shuf8); }

__attribute__((target("avx2")))
static inline __m256i rotr12_256(__m256i x) { return _mm256_xor_si256(_mm256_srli_epi32(x, 12), _mm256_slli_epi32(x, 20)); }

__attribute__((target("avx2")))
static inline __m256i rotr7_256(__m256i x) { return _mm256_xor_si256(_mm256_srli_epi32(x, 7), _mm256_slli_epi32(x, 25)); }

__attribute__((target("avx2")))
static inline __m256i load_pair128(const uint8_t *lo, const uint8_t *hi) {
  __m128i a = _mm_loadu_si128((const __m128i *)lo);
  __m128i b = _mm_loadu_si128((const __m128i *)hi);
  return _mm256_inserti128_si256(_mm256_castsi128_si256(a), b, 1);
}

#define G8_AVX2(v, a, b, c, d, x, y, s16, s8)                                  \
  do {                                                                         \
    (v)[a] = _mm256_add_epi32(_mm256_add_epi32((v)[a], (v)[b]), (x));          \
    (v)[d] = rotr16_256(_mm256_xor_si256((v)[d], (v)[a]), (s16));              \
    (v)[c] = _mm256_add_epi32((v)[c], (v)[d]);                                 \
    (v)[b] = rotr12_256(_mm256_xor_si256((v)[b], (v)[c]));                     \
    (v)[a] = _mm256_add_epi32(_mm256_add_epi32((v)[a], (v)[b]), (y));          \
    (v)[d] = rotr8_256(_mm256_xor_si256((v)[d], (v)[a]), (s8));                \
    (v)[c] = _mm256_add_epi32((v)[c], (v)[d]);                                 \
    (v)[b] = rotr7_256(_mm256_xor_si256((v)[b], (v)[c]));                      \
  } while (0)

__attribute__((target("avx2")))
static void hash8_avx2(const uint8_t *const inputs[8], size_t blocks, const uint32_t key[8], uint64_t counter,
                       bool increment_counter, uint8_t flags, uint8_t flags_start, uint8_t flags_end, uint8_t *out) {
  const __m256i shuf16 = _mm256_setr_epi8(
      2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13, 2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13);
  const __m256i shuf8 = _mm256_setr_epi8(
      1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12, 1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12);

  __m256i h[8];
  for (size_t i = 0; i < 8; i++) h[i] = _mm256_set1_epi32((int)key[i]);

  uint64_t c[8];
  for (size_t i = 0; i < 8; i++) c[i] = increment_counter ? counter + i : counter;
  __m256i ctr_lo = _mm256_setr_epi32((int)counter_low(c[0]), (int)counter_low(c[1]), (int)counter_low(c[2]),
                                     (int)counter_low(c[3]), (int)counter_low(c[4]), (int)counter_low(c[5]),
                                     (int)counter_low(c[6]), (int)counter_low(c[7]));
  __m256i ctr_hi = _mm256_setr_epi32((int)counter_high(c[0]), (int)counter_high(c[1]), (int)counter_high(c[2]),
                                     (int)counter_high(c[3]), (int)counter_high(c[4]), (int)counter_high(c[5]),
                                     (int)counter_high(c[6]), (int)counter_high(c[7]));
  __m256i blen = _mm256_set1_epi32(BLAKE3_BLOCK_LEN);

  for (size_t blk = 0; blk < blocks; blk++) {
    uint8_t bflags = flags;
    if (blk == 0) bflags |= flags_start;
    if (blk + 1 == blocks) bflags |= flags_end;

    __m256i m[16];
    size_t off = blk * BLAKE3_BLOCK_LEN;
    for (size_t q = 0; q < 4; q++) {
      size_t boff = off + q * 16;
      __m256i r0 = load_pair128(inputs[0] + boff, inputs[4] + boff);
      __m256i r1 = load_pair128(inputs[1] + boff, inputs[5] + boff);
      __m256i r2 = load_pair128(inputs[2] + boff, inputs[6] + boff);
      __m256i r3 = load_pair128(inputs[3] + boff, inputs[7] + boff);
      __m256i t0 = _mm256_unpacklo_epi32(r0, r1);
      __m256i t1 = _mm256_unpackhi_epi32(r0, r1);
      __m256i t2 = _mm256_unpacklo_epi32(r2, r3);
      __m256i t3 = _mm256_unpackhi_epi32(r2, r3);
      m[q * 4 + 0] = _mm256_unpacklo_epi64(t0, t2);
      m[q * 4 + 1] = _mm256_unpackhi_epi64(t0, t2);
      m[q * 4 + 2] = _mm256_unpacklo_epi64(t1, t3);
      m[q * 4 + 3] = _mm256_unpackhi_epi64(t1, t3);
    }

    __m256i v[16];
    for (size_t i = 0; i < 8; i++) v[i] = h[i];
    v[8] = _mm256_set1_epi32((int)IV[0]);
    v[9] = _mm256_set1_epi32((int)IV[1]);
    v[10] = _mm256_set1_epi32((int)IV[2]);
    v[11] = _mm256_set1_epi32((int)IV[3]);
    v[12] = ctr_lo;
    v[13] = ctr_hi;
    v[14] = blen;
    v[15] = _mm256_set1_epi32((int)bflags);

    for (size_t round = 0; round < 7; round++) {
      const uint8_t *s = MSG_SCHEDULE[round];
      G8_AVX2(v, 0, 4, 8, 12, m[s[0]], m[s[1]], shuf16, shuf8);
      G8_AVX2(v, 1, 5, 9, 13, m[s[2]], m[s[3]], shuf16, shuf8);
      G8_AVX2(v, 2, 6, 10, 14, m[s[4]], m[s[5]], shuf16, shuf8);
      G8_AVX2(v, 3, 7, 11, 15, m[s[6]], m[s[7]], shuf16, shuf8);
      G8_AVX2(v, 0, 5, 10, 15, m[s[8]], m[s[9]], shuf16, shuf8);
      G8_AVX2(v, 1, 6, 11, 12, m[s[10]], m[s[11]], shuf16, shuf8);
      G8_AVX2(v, 2, 7, 8, 13, m[s[12]], m[s[13]], shuf16, shuf8);
      G8_AVX2(v, 3, 4, 9, 14, m[s[14]], m[s[15]], shuf16, shuf8);
    }

    for (size_t i = 0; i < 8; i++) h[i] = _mm256_xor_si256(v[i], v[i + 8]);
  }

  for (size_t q = 0; q < 2; q++) {
    __m256i t0 = _mm256_unpacklo_epi32(h[q * 4 + 0], h[q * 4 + 1]);
    __m256i t1 = _mm256_unpackhi_epi32(h[q * 4 + 0], h[q * 4 + 1]);
    __m256i t2 = _mm256_unpacklo_epi32(h[q * 4 + 2], h[q * 4 + 3]);
    __m256i t3 = _mm256_unpackhi_epi32(h[q * 4 + 2], h[q * 4 + 3]);
    __m256i r0 = _mm256_unpacklo_epi64(t0, t2);
    __m256i r1 = _mm256_unpackhi_epi64(t0, t2);
    __m256i r2 = _mm256_unpacklo_epi64(t1, t3);
    __m256i r3 = _mm256_unpackhi_epi64(t1, t3);
    _mm_storeu_si128((__m128i *)(out + 0 * 32 + q * 16), _mm256_castsi256_si128(r0));
    _mm_storeu_si128((__m128i *)(out + 4 * 32 + q * 16), _mm256_extracti128_si256(r0, 1));
    _mm_storeu_si128((__m128i *)(out + 1 * 32 + q * 16), _mm256_castsi256_si128(r1));
    _mm_storeu_si128((__m128i *)(out + 5 * 32 + q * 16), _mm256_extracti128_si256(r1, 1));
    _mm_storeu_si128((__m128i *)(out + 2 * 32 + q * 16), _mm256_castsi256_si128(r2));
    _mm_storeu_si128((__m128i *)(out + 6 * 32 + q * 16), _mm256_extracti128_si256(r2, 1));
    _mm_storeu_si128((__m128i *)(out + 3 * 32 + q * 16), _mm256_castsi256_si128(r3));
    _mm_storeu_si128((__m128i *)(out + 7 * 32 + q * 16), _mm256_extracti128_si256(r3, 1));
  }
}

__attribute__((target("sse4.1")))
static void hash_one_sse41(const uint8_t *input, size_t blocks, const uint32_t key[8], uint64_t counter, uint8_t flags,
                           uint8_t flags_start, uint8_t flags_end, uint8_t out[BLAKE3_OUT_LEN]) {
  uint32_t cv[8];
  memcpy(cv, key, BLAKE3_KEY_LEN);
  uint8_t block_flags = flags | flags_start;
  while (blocks > 0) {
    if (blocks == 1) block_flags |= flags_end;
    compress_in_place_sse41(cv, input, BLAKE3_BLOCK_LEN, counter, block_flags);
    input += BLAKE3_BLOCK_LEN;
    blocks--;
    block_flags = flags;
  }
  store_cv_words(out, cv);
}
#endif

#if BC_BLAKE3_NEON
static inline uint32x4_t rotr16_neon(uint32x4_t x) { return vreinterpretq_u32_u16(vrev32q_u16(vreinterpretq_u16_u32(x))); }
static inline uint32x4_t rotr12_neon(uint32x4_t x) { return vsriq_n_u32(vshlq_n_u32(x, 20), x, 12); }
static inline uint32x4_t rotr8_neon(uint32x4_t x) { return vsriq_n_u32(vshlq_n_u32(x, 24), x, 8); }
static inline uint32x4_t rotr7_neon(uint32x4_t x) { return vsriq_n_u32(vshlq_n_u32(x, 25), x, 7); }

#define G4_NEON(v, a, b, c, d, x, y)                             \
  do {                                                           \
    (v)[a] = vaddq_u32(vaddq_u32((v)[a], (v)[b]), (x));          \
    (v)[d] = rotr16_neon(veorq_u32((v)[d], (v)[a]));             \
    (v)[c] = vaddq_u32((v)[c], (v)[d]);                          \
    (v)[b] = rotr12_neon(veorq_u32((v)[b], (v)[c]));             \
    (v)[a] = vaddq_u32(vaddq_u32((v)[a], (v)[b]), (y));          \
    (v)[d] = rotr8_neon(veorq_u32((v)[d], (v)[a]));              \
    (v)[c] = vaddq_u32((v)[c], (v)[d]);                          \
    (v)[b] = rotr7_neon(veorq_u32((v)[b], (v)[c]));              \
  } while (0)

static void hash4_neon(const uint8_t *const inputs[4], size_t blocks, const uint32_t key[8], uint64_t counter,
                       bool increment_counter, uint8_t flags, uint8_t flags_start, uint8_t flags_end, uint8_t *out) {
  uint32x4_t h[8];
  for (size_t i = 0; i < 8; i++) h[i] = vdupq_n_u32(key[i]);

  uint32_t clo[4], chi[4];
  for (size_t i = 0; i < 4; i++) {
    uint64_t c = increment_counter ? counter + i : counter;
    clo[i] = counter_low(c);
    chi[i] = counter_high(c);
  }
  uint32x4_t ctr_lo = vld1q_u32(clo);
  uint32x4_t ctr_hi = vld1q_u32(chi);
  uint32x4_t blen = vdupq_n_u32(BLAKE3_BLOCK_LEN);

  for (size_t blk = 0; blk < blocks; blk++) {
    uint8_t bflags = flags;
    if (blk == 0) bflags |= flags_start;
    if (blk + 1 == blocks) bflags |= flags_end;

    uint32x4_t m[16];
    size_t off = blk * BLAKE3_BLOCK_LEN;
    for (size_t q = 0; q < 4; q++) {
      uint32_t w0[4], w1[4], w2[4], w3[4];
      memcpy(w0, inputs[0] + off + q * 16, 16);
      memcpy(w1, inputs[1] + off + q * 16, 16);
      memcpy(w2, inputs[2] + off + q * 16, 16);
      memcpy(w3, inputs[3] + off + q * 16, 16);
      uint32x4_t r0 = vld1q_u32(w0), r1 = vld1q_u32(w1), r2 = vld1q_u32(w2), r3 = vld1q_u32(w3);
      uint32x4x2_t t0 = vtrnq_u32(r0, r1);
      uint32x4x2_t t1 = vtrnq_u32(r2, r3);
      m[q * 4 + 0] = vcombine_u32(vget_low_u32(t0.val[0]), vget_low_u32(t1.val[0]));
      m[q * 4 + 1] = vcombine_u32(vget_low_u32(t0.val[1]), vget_low_u32(t1.val[1]));
      m[q * 4 + 2] = vcombine_u32(vget_high_u32(t0.val[0]), vget_high_u32(t1.val[0]));
      m[q * 4 + 3] = vcombine_u32(vget_high_u32(t0.val[1]), vget_high_u32(t1.val[1]));
    }

    uint32x4_t v[16];
    for (size_t i = 0; i < 8; i++) v[i] = h[i];
    v[8] = vdupq_n_u32(IV[0]);
    v[9] = vdupq_n_u32(IV[1]);
    v[10] = vdupq_n_u32(IV[2]);
    v[11] = vdupq_n_u32(IV[3]);
    v[12] = ctr_lo;
    v[13] = ctr_hi;
    v[14] = blen;
    v[15] = vdupq_n_u32(bflags);

    for (size_t round = 0; round < 7; round++) {
      const uint8_t *s = MSG_SCHEDULE[round];
      G4_NEON(v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
      G4_NEON(v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
      G4_NEON(v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
      G4_NEON(v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
      G4_NEON(v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
      G4_NEON(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
      G4_NEON(v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
      G4_NEON(v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }

    for (size_t i = 0; i < 8; i++) h[i] = veorq_u32(v[i], v[i + 8]);
  }

  for (size_t q = 0; q < 2; q++) {
    uint32x4x2_t t0 = vtrnq_u32(h[q * 4 + 0], h[q * 4 + 1]);
    uint32x4x2_t t1 = vtrnq_u32(h[q * 4 + 2], h[q * 4 + 3]);
    uint32_t tmp[4];
    vst1q_u32(tmp, vcombine_u32(vget_low_u32(t0.val[0]), vget_low_u32(t1.val[0])));
    memcpy(out + 0 * 32 + q * 16, tmp, 16);
    vst1q_u32(tmp, vcombine_u32(vget_low_u32(t0.val[1]), vget_low_u32(t1.val[1])));
    memcpy(out + 1 * 32 + q * 16, tmp, 16);
    vst1q_u32(tmp, vcombine_u32(vget_high_u32(t0.val[0]), vget_high_u32(t1.val[0])));
    memcpy(out + 2 * 32 + q * 16, tmp, 16);
    vst1q_u32(tmp, vcombine_u32(vget_high_u32(t0.val[1]), vget_high_u32(t1.val[1])));
    memcpy(out + 3 * 32 + q * 16, tmp, 16);
  }
}
#endif

void blake3_compress_in_place(uint32_t cv[8], const uint8_t block[BLAKE3_BLOCK_LEN], uint8_t block_len, uint64_t counter,
                              uint8_t flags) {
#if BC_BLAKE3_X86_SIMD
  if (__builtin_cpu_supports("sse4.1")) {
    compress_in_place_sse41(cv, block, block_len, counter, flags);
    return;
  }
#endif
  blake3_compress_in_place_portable(cv, block, block_len, counter, flags);
}

void blake3_compress_xof(const uint32_t cv[8], const uint8_t block[BLAKE3_BLOCK_LEN], uint8_t block_len, uint64_t counter,
                         uint8_t flags, uint8_t out[64]) {
#if BC_BLAKE3_X86_SIMD
  if (__builtin_cpu_supports("sse4.1")) {
    compress_xof_sse41(cv, block, block_len, counter, flags, out);
    return;
  }
#endif
  blake3_compress_xof_portable(cv, block, block_len, counter, flags, out);
}

void blake3_xof_many(const uint32_t cv[8], const uint8_t block[BLAKE3_BLOCK_LEN], uint8_t block_len, uint64_t counter,
                     uint8_t flags, uint8_t out[64], size_t outblocks) {
  for (size_t i = 0; i < outblocks; ++i) {
    blake3_compress_xof(cv, block, block_len, counter + i, flags, out + 64 * i);
  }
}

void blake3_hash_many(const uint8_t *const *inputs, size_t num_inputs, size_t blocks, const uint32_t key[8], uint64_t counter,
                      bool increment_counter, uint8_t flags, uint8_t flags_start, uint8_t flags_end, uint8_t *out) {
#if BC_BLAKE3_X86_SIMD
  if (__builtin_cpu_supports("avx2")) {
    while (num_inputs >= 8) {
      hash8_avx2(inputs, blocks, key, counter, increment_counter, flags, flags_start, flags_end, out);
      if (increment_counter) counter += 8;
      inputs += 8;
      num_inputs -= 8;
      out += 8 * BLAKE3_OUT_LEN;
    }
  }
  if (__builtin_cpu_supports("sse4.1")) {
    while (num_inputs >= 4) {
      hash4_sse41(inputs, blocks, key, counter, increment_counter, flags, flags_start, flags_end, out);
      if (increment_counter) counter += 4;
      inputs += 4;
      num_inputs -= 4;
      out += 4 * BLAKE3_OUT_LEN;
    }
    while (num_inputs > 0) {
      hash_one_sse41(inputs[0], blocks, key, counter, flags, flags_start, flags_end, out);
      if (increment_counter) counter += 1;
      inputs += 1;
      num_inputs -= 1;
      out += BLAKE3_OUT_LEN;
    }
    return;
  }
#elif BC_BLAKE3_NEON
  while (num_inputs >= 4) {
    hash4_neon(inputs, blocks, key, counter, increment_counter, flags, flags_start, flags_end, out);
    if (increment_counter) counter += 4;
    inputs += 4;
    num_inputs -= 4;
    out += 4 * BLAKE3_OUT_LEN;
  }
#endif
  blake3_hash_many_portable(inputs, num_inputs, blocks, key, counter, increment_counter, flags, flags_start, flags_end, out);
}

void bc_blake3_short(const uint8_t *data, size_t len, uint8_t *out, size_t out_len) {
  if (out_len == 0) return;
  uint8_t wide[64];
  if (len == BLAKE3_BLOCK_LEN) {
    blake3_compress_xof(IV, data, BLAKE3_BLOCK_LEN, 0, CHUNK_START | CHUNK_END | ROOT, wide);
  } else {
    uint8_t block[BLAKE3_BLOCK_LEN] = {0};
    if (len > 0) memcpy(block, data, len);
    blake3_compress_xof(IV, block, (uint8_t)len, 0, CHUNK_START | CHUNK_END | ROOT, wide);
    bc_volatile_zero(block, sizeof block);
  }
  memcpy(out, wide, out_len);
  bc_volatile_zero(wide, sizeof wide);
}

size_t blake3_simd_degree(void) {
#if BC_BLAKE3_X86_SIMD
  if (__builtin_cpu_supports("avx2")) return 8;
  if (__builtin_cpu_supports("sse4.1")) return 4;
#elif BC_BLAKE3_NEON
  return 4;
#endif
  return 1;
}
