/* Portable ISO C11 Keccak-f[1600], SHA3-256, SHA3-512, SHAKE128, and SHAKE256,
 * plus 4-way batched Keccak-f[1600] (runtime-dispatched AVX2, AArch64 NEON, and
 * portable C11 fallback).
 *
 * Compiles with zero OS headers on native targets and wasm32-unknown-unknown.
 */
#include "keccak.h"
#include "api.h"

#include <string.h>

#if defined(__x86_64__) && !defined(__wasm__) && !defined(_WIN32) && (defined(__clang__) || defined(__GNUC__))
#define BC_KECCAK_X86_SIMD 1
#include <immintrin.h>
#else
#define BC_KECCAK_X86_SIMD 0
#endif

#if defined(__aarch64__) && !defined(__ARM_BIG_ENDIAN) && !defined(__wasm__)
#define BC_KECCAK_NEON 1
#include <arm_neon.h>
#else
#define BC_KECCAK_NEON 0
#endif

static const uint64_t keccak_rc[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
};

static inline uint64_t rotl64(uint64_t x, unsigned r) { return (x << r) | (x >> (64u - r)); }

static inline uint64_t load64_le(const uint8_t *p) {
  return (uint64_t)p[0] | ((uint64_t)p[1] << 8) | ((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24) |
         ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) | ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

static inline void store64_le(uint8_t *p, uint64_t v) {
  p[0] = (uint8_t)v;
  p[1] = (uint8_t)(v >> 8);
  p[2] = (uint8_t)(v >> 16);
  p[3] = (uint8_t)(v >> 24);
  p[4] = (uint8_t)(v >> 32);
  p[5] = (uint8_t)(v >> 40);
  p[6] = (uint8_t)(v >> 48);
  p[7] = (uint8_t)(v >> 56);
}

#define KECCAK_F1600_BODY(st)                                                    \
  do {                                                                           \
    uint64_t Aba = (st)[0], Abe = (st)[1], Abi = (st)[2], Abo = (st)[3],         \
             Abu = (st)[4];                                                      \
    uint64_t Aga = (st)[5], Age = (st)[6], Agi = (st)[7], Ago = (st)[8],         \
             Agu = (st)[9];                                                      \
    uint64_t Aka = (st)[10], Ake = (st)[11], Aki = (st)[12], Ako = (st)[13],     \
             Aku = (st)[14];                                                     \
    uint64_t Ama = (st)[15], Ame = (st)[16], Ami = (st)[17], Amo = (st)[18],     \
             Amu = (st)[19];                                                     \
    uint64_t Asa = (st)[20], Ase = (st)[21], Asi = (st)[22], Aso = (st)[23],     \
             Asu = (st)[24];                                                     \
                                                                                 \
    for (unsigned round = 0; round < 24; round += 2) {                           \
      uint64_t BCa = Aba ^ Aga ^ Aka ^ Ama ^ Asa;                                \
      uint64_t BCe = Abe ^ Age ^ Ake ^ Ame ^ Ase;                                \
      uint64_t BCi = Abi ^ Agi ^ Aki ^ Ami ^ Asi;                                \
      uint64_t BCo = Abo ^ Ago ^ Ako ^ Amo ^ Aso;                                \
      uint64_t BCu = Abu ^ Agu ^ Aku ^ Amu ^ Asu;                                \
                                                                                 \
      uint64_t Da = BCu ^ rotl64(BCe, 1);                                        \
      uint64_t De = BCa ^ rotl64(BCi, 1);                                        \
      uint64_t Di = BCe ^ rotl64(BCo, 1);                                        \
      uint64_t Do = BCi ^ rotl64(BCu, 1);                                        \
      uint64_t Du = BCo ^ rotl64(BCa, 1);                                        \
                                                                                 \
      Aba ^= Da;                                                                 \
      BCa = Aba;                                                                 \
      Age ^= De;                                                                 \
      BCe = rotl64(Age, 44);                                                     \
      Aki ^= Di;                                                                 \
      BCi = rotl64(Aki, 43);                                                     \
      Amo ^= Do;                                                                 \
      BCo = rotl64(Amo, 21);                                                     \
      Asu ^= Du;                                                                 \
      BCu = rotl64(Asu, 14);                                                     \
      uint64_t Eba = BCa ^ ((~BCe) & BCi) ^ keccak_rc[round];                    \
      uint64_t Ebe = BCe ^ ((~BCi) & BCo);                                       \
      uint64_t Ebi = BCi ^ ((~BCo) & BCu);                                       \
      uint64_t Ebo = BCo ^ ((~BCu) & BCa);                                       \
      uint64_t Ebu = BCu ^ ((~BCa) & BCe);                                       \
                                                                                 \
      Abo ^= Do;                                                                 \
      BCa = rotl64(Abo, 28);                                                     \
      Agu ^= Du;                                                                 \
      BCe = rotl64(Agu, 20);                                                     \
      Aka ^= Da;                                                                 \
      BCi = rotl64(Aka, 3);                                                      \
      Ame ^= De;                                                                 \
      BCo = rotl64(Ame, 45);                                                     \
      Asi ^= Di;                                                                 \
      BCu = rotl64(Asi, 61);                                                     \
      uint64_t Ega = BCa ^ ((~BCe) & BCi);                                       \
      uint64_t Ege = BCe ^ ((~BCi) & BCo);                                       \
      uint64_t Egi = BCi ^ ((~BCo) & BCu);                                       \
      uint64_t Ego = BCo ^ ((~BCu) & BCa);                                       \
      uint64_t Egu = BCu ^ ((~BCa) & BCe);                                       \
                                                                                 \
      Abe ^= De;                                                                 \
      BCa = rotl64(Abe, 1);                                                      \
      Agi ^= Di;                                                                 \
      BCe = rotl64(Agi, 6);                                                      \
      Ako ^= Do;                                                                 \
      BCi = rotl64(Ako, 25);                                                     \
      Amu ^= Du;                                                                 \
      BCo = rotl64(Amu, 8);                                                      \
      Asa ^= Da;                                                                 \
      BCu = rotl64(Asa, 18);                                                     \
      uint64_t Eka = BCa ^ ((~BCe) & BCi);                                       \
      uint64_t Eke = BCe ^ ((~BCi) & BCo);                                       \
      uint64_t Eki = BCi ^ ((~BCo) & BCu);                                       \
      uint64_t Eko = BCo ^ ((~BCu) & BCa);                                       \
      uint64_t Eku = BCu ^ ((~BCa) & BCe);                                       \
                                                                                 \
      Abu ^= Du;                                                                 \
      BCa = rotl64(Abu, 27);                                                     \
      Aga ^= Da;                                                                 \
      BCe = rotl64(Aga, 36);                                                     \
      Ake ^= De;                                                                 \
      BCi = rotl64(Ake, 10);                                                     \
      Ami ^= Di;                                                                 \
      BCo = rotl64(Ami, 15);                                                     \
      Aso ^= Do;                                                                 \
      BCu = rotl64(Aso, 56);                                                     \
      uint64_t Ema = BCa ^ ((~BCe) & BCi);                                       \
      uint64_t Eme = BCe ^ ((~BCi) & BCo);                                       \
      uint64_t Emi = BCi ^ ((~BCo) & BCu);                                       \
      uint64_t Emo = BCo ^ ((~BCu) & BCa);                                       \
      uint64_t Emu = BCu ^ ((~BCa) & BCe);                                       \
                                                                                 \
      Abi ^= Di;                                                                 \
      BCa = rotl64(Abi, 62);                                                     \
      Ago ^= Do;                                                                 \
      BCe = rotl64(Ago, 55);                                                     \
      Aku ^= Du;                                                                 \
      BCi = rotl64(Aku, 39);                                                     \
      Ama ^= Da;                                                                 \
      BCo = rotl64(Ama, 41);                                                     \
      Ase ^= De;                                                                 \
      BCu = rotl64(Ase, 2);                                                      \
      uint64_t Esa = BCa ^ ((~BCe) & BCi);                                       \
      uint64_t Ese = BCe ^ ((~BCi) & BCo);                                       \
      uint64_t Esi = BCi ^ ((~BCo) & BCu);                                       \
      uint64_t Eso = BCo ^ ((~BCu) & BCa);                                       \
      uint64_t Esu = BCu ^ ((~BCa) & BCe);                                       \
                                                                                 \
      BCa = Eba ^ Ega ^ Eka ^ Ema ^ Esa;                                         \
      BCe = Ebe ^ Ege ^ Eke ^ Eme ^ Ese;                                         \
      BCi = Ebi ^ Egi ^ Eki ^ Emi ^ Esi;                                         \
      BCo = Ebo ^ Ego ^ Eko ^ Emo ^ Eso;                                         \
      BCu = Ebu ^ Egu ^ Eku ^ Emu ^ Esu;                                         \
                                                                                 \
      Da = BCu ^ rotl64(BCe, 1);                                                 \
      De = BCa ^ rotl64(BCi, 1);                                                 \
      Di = BCe ^ rotl64(BCo, 1);                                                 \
      Do = BCi ^ rotl64(BCu, 1);                                                 \
      Du = BCo ^ rotl64(BCa, 1);                                                 \
                                                                                 \
      Eba ^= Da;                                                                 \
      BCa = Eba;                                                                 \
      Ege ^= De;                                                                 \
      BCe = rotl64(Ege, 44);                                                     \
      Eki ^= Di;                                                                 \
      BCi = rotl64(Eki, 43);                                                     \
      Emo ^= Do;                                                                 \
      BCo = rotl64(Emo, 21);                                                     \
      Esu ^= Du;                                                                 \
      BCu = rotl64(Esu, 14);                                                     \
      Aba = BCa ^ ((~BCe) & BCi) ^ keccak_rc[round + 1];                         \
      Abe = BCe ^ ((~BCi) & BCo);                                                \
      Abi = BCi ^ ((~BCo) & BCu);                                                \
      Abo = BCo ^ ((~BCu) & BCa);                                                \
      Abu = BCu ^ ((~BCa) & BCe);                                                \
                                                                                 \
      Ebo ^= Do;                                                                 \
      BCa = rotl64(Ebo, 28);                                                     \
      Egu ^= Du;                                                                 \
      BCe = rotl64(Egu, 20);                                                     \
      Eka ^= Da;                                                                 \
      BCi = rotl64(Eka, 3);                                                      \
      Eme ^= De;                                                                 \
      BCo = rotl64(Eme, 45);                                                     \
      Esi ^= Di;                                                                 \
      BCu = rotl64(Esi, 61);                                                     \
      Aga = BCa ^ ((~BCe) & BCi);                                                \
      Age = BCe ^ ((~BCi) & BCo);                                                \
      Agi = BCi ^ ((~BCo) & BCu);                                                \
      Ago = BCo ^ ((~BCu) & BCa);                                                \
      Agu = BCu ^ ((~BCa) & BCe);                                                \
                                                                                 \
      Ebe ^= De;                                                                 \
      BCa = rotl64(Ebe, 1);                                                      \
      Egi ^= Di;                                                                 \
      BCe = rotl64(Egi, 6);                                                      \
      Eko ^= Do;                                                                 \
      BCi = rotl64(Eko, 25);                                                     \
      Emu ^= Du;                                                                 \
      BCo = rotl64(Emu, 8);                                                      \
      Esa ^= Da;                                                                 \
      BCu = rotl64(Esa, 18);                                                     \
      Aka = BCa ^ ((~BCe) & BCi);                                                \
      Ake = BCe ^ ((~BCi) & BCo);                                                \
      Aki = BCi ^ ((~BCo) & BCu);                                                \
      Ako = BCo ^ ((~BCu) & BCa);                                                \
      Aku = BCu ^ ((~BCa) & BCe);                                                \
                                                                                 \
      Ebu ^= Du;                                                                 \
      BCa = rotl64(Ebu, 27);                                                     \
      Ega ^= Da;                                                                 \
      BCe = rotl64(Ega, 36);                                                     \
      Eke ^= De;                                                                 \
      BCi = rotl64(Eke, 10);                                                     \
      Emi ^= Di;                                                                 \
      BCo = rotl64(Emi, 15);                                                     \
      Eso ^= Do;                                                                 \
      BCu = rotl64(Eso, 56);                                                     \
      Ama = BCa ^ ((~BCe) & BCi);                                                \
      Ame = BCe ^ ((~BCi) & BCo);                                                \
      Ami = BCi ^ ((~BCo) & BCu);                                                \
      Amo = BCo ^ ((~BCu) & BCa);                                                \
      Amu = BCu ^ ((~BCa) & BCe);                                                \
                                                                                 \
      Ebi ^= Di;                                                                 \
      BCa = rotl64(Ebi, 62);                                                     \
      Ego ^= Do;                                                                 \
      BCe = rotl64(Ego, 55);                                                     \
      Eku ^= Du;                                                                 \
      BCi = rotl64(Eku, 39);                                                     \
      Ema ^= Da;                                                                 \
      BCo = rotl64(Ema, 41);                                                     \
      Ese ^= De;                                                                 \
      BCu = rotl64(Ese, 2);                                                      \
      Asa = BCa ^ ((~BCe) & BCi);                                                \
      Ase = BCe ^ ((~BCi) & BCo);                                                \
      Asi = BCi ^ ((~BCo) & BCu);                                                \
      Aso = BCo ^ ((~BCu) & BCa);                                                \
      Asu = BCu ^ ((~BCa) & BCe);                                                \
    }                                                                            \
                                                                                 \
    (st)[0] = Aba;                                                               \
    (st)[1] = Abe;                                                               \
    (st)[2] = Abi;                                                               \
    (st)[3] = Abo;                                                               \
    (st)[4] = Abu;                                                               \
    (st)[5] = Aga;                                                               \
    (st)[6] = Age;                                                               \
    (st)[7] = Agi;                                                               \
    (st)[8] = Ago;                                                               \
    (st)[9] = Agu;                                                               \
    (st)[10] = Aka;                                                              \
    (st)[11] = Ake;                                                              \
    (st)[12] = Aki;                                                              \
    (st)[13] = Ako;                                                              \
    (st)[14] = Aku;                                                              \
    (st)[15] = Ama;                                                              \
    (st)[16] = Ame;                                                              \
    (st)[17] = Ami;                                                              \
    (st)[18] = Amo;                                                              \
    (st)[19] = Amu;                                                              \
    (st)[20] = Asa;                                                              \
    (st)[21] = Ase;                                                              \
    (st)[22] = Asi;                                                              \
    (st)[23] = Aso;                                                              \
    (st)[24] = Asu;                                                              \
  } while (0)

static void keccak_f1600_portable(uint64_t st[25]) { KECCAK_F1600_BODY(st); }

#if BC_KECCAK_X86_SIMD
__attribute__((target("bmi,bmi2")))
static void keccak_f1600_bmi(uint64_t st[25]) { KECCAK_F1600_BODY(st); }
#endif

static void keccak_f1600(uint64_t st[25]) {
#if BC_KECCAK_X86_SIMD
  if (__builtin_cpu_supports("bmi") && __builtin_cpu_supports("bmi2")) {
    keccak_f1600_bmi(st);
    return;
  }
#endif
  keccak_f1600_portable(st);
}

#if BC_KECCAK_X86_SIMD
#define VXOR4(a, b) _mm256_xor_si256((a), (b))
#define VROL4(x, r) _mm256_or_si256(_mm256_slli_epi64((x), (r)), _mm256_srli_epi64((x), 64 - (r)))
#define VCHI4(a, b, c) _mm256_xor_si256((a), _mm256_andnot_si256((b), (c)))

__attribute__((target("avx2")))
static void keccak_f1600x4_avx2(uint64_t st[25][4]) {
  __m256i Aba = _mm256_loadu_si256((const __m256i *)st[0]);
  __m256i Abe = _mm256_loadu_si256((const __m256i *)st[1]);
  __m256i Abi = _mm256_loadu_si256((const __m256i *)st[2]);
  __m256i Abo = _mm256_loadu_si256((const __m256i *)st[3]);
  __m256i Abu = _mm256_loadu_si256((const __m256i *)st[4]);
  __m256i Aga = _mm256_loadu_si256((const __m256i *)st[5]);
  __m256i Age = _mm256_loadu_si256((const __m256i *)st[6]);
  __m256i Agi = _mm256_loadu_si256((const __m256i *)st[7]);
  __m256i Ago = _mm256_loadu_si256((const __m256i *)st[8]);
  __m256i Agu = _mm256_loadu_si256((const __m256i *)st[9]);
  __m256i Aka = _mm256_loadu_si256((const __m256i *)st[10]);
  __m256i Ake = _mm256_loadu_si256((const __m256i *)st[11]);
  __m256i Aki = _mm256_loadu_si256((const __m256i *)st[12]);
  __m256i Ako = _mm256_loadu_si256((const __m256i *)st[13]);
  __m256i Aku = _mm256_loadu_si256((const __m256i *)st[14]);
  __m256i Ama = _mm256_loadu_si256((const __m256i *)st[15]);
  __m256i Ame = _mm256_loadu_si256((const __m256i *)st[16]);
  __m256i Ami = _mm256_loadu_si256((const __m256i *)st[17]);
  __m256i Amo = _mm256_loadu_si256((const __m256i *)st[18]);
  __m256i Amu = _mm256_loadu_si256((const __m256i *)st[19]);
  __m256i Asa = _mm256_loadu_si256((const __m256i *)st[20]);
  __m256i Ase = _mm256_loadu_si256((const __m256i *)st[21]);
  __m256i Asi = _mm256_loadu_si256((const __m256i *)st[22]);
  __m256i Aso = _mm256_loadu_si256((const __m256i *)st[23]);
  __m256i Asu = _mm256_loadu_si256((const __m256i *)st[24]);

  for (unsigned round = 0; round < 24; round += 2) {
    __m256i BCa = VXOR4(VXOR4(VXOR4(VXOR4(Aba, Aga), Aka), Ama), Asa);
    __m256i BCe = VXOR4(VXOR4(VXOR4(VXOR4(Abe, Age), Ake), Ame), Ase);
    __m256i BCi = VXOR4(VXOR4(VXOR4(VXOR4(Abi, Agi), Aki), Ami), Asi);
    __m256i BCo = VXOR4(VXOR4(VXOR4(VXOR4(Abo, Ago), Ako), Amo), Aso);
    __m256i BCu = VXOR4(VXOR4(VXOR4(VXOR4(Abu, Agu), Aku), Amu), Asu);

    __m256i Da = VXOR4(BCu, VROL4(BCe, 1));
    __m256i De = VXOR4(BCa, VROL4(BCi, 1));
    __m256i Di = VXOR4(BCe, VROL4(BCo, 1));
    __m256i Do = VXOR4(BCi, VROL4(BCu, 1));
    __m256i Du = VXOR4(BCo, VROL4(BCa, 1));

    Aba = VXOR4(Aba, Da);
    BCa = Aba;
    Age = VXOR4(Age, De);
    BCe = VROL4(Age, 44);
    Aki = VXOR4(Aki, Di);
    BCi = VROL4(Aki, 43);
    Amo = VXOR4(Amo, Do);
    BCo = VROL4(Amo, 21);
    Asu = VXOR4(Asu, Du);
    BCu = VROL4(Asu, 14);
    __m256i Eba = VXOR4(VCHI4(BCa, BCe, BCi), _mm256_set1_epi64x((long long)keccak_rc[round]));
    __m256i Ebe = VCHI4(BCe, BCi, BCo);
    __m256i Ebi = VCHI4(BCi, BCo, BCu);
    __m256i Ebo = VCHI4(BCo, BCu, BCa);
    __m256i Ebu = VCHI4(BCu, BCa, BCe);

    Abo = VXOR4(Abo, Do);
    BCa = VROL4(Abo, 28);
    Agu = VXOR4(Agu, Du);
    BCe = VROL4(Agu, 20);
    Aka = VXOR4(Aka, Da);
    BCi = VROL4(Aka, 3);
    Ame = VXOR4(Ame, De);
    BCo = VROL4(Ame, 45);
    Asi = VXOR4(Asi, Di);
    BCu = VROL4(Asi, 61);
    __m256i Ega = VCHI4(BCa, BCe, BCi);
    __m256i Ege = VCHI4(BCe, BCi, BCo);
    __m256i Egi = VCHI4(BCi, BCo, BCu);
    __m256i Ego = VCHI4(BCo, BCu, BCa);
    __m256i Egu = VCHI4(BCu, BCa, BCe);

    Abe = VXOR4(Abe, De);
    BCa = VROL4(Abe, 1);
    Agi = VXOR4(Agi, Di);
    BCe = VROL4(Agi, 6);
    Ako = VXOR4(Ako, Do);
    BCi = VROL4(Ako, 25);
    Amu = VXOR4(Amu, Du);
    BCo = VROL4(Amu, 8);
    Asa = VXOR4(Asa, Da);
    BCu = VROL4(Asa, 18);
    __m256i Eka = VCHI4(BCa, BCe, BCi);
    __m256i Eke = VCHI4(BCe, BCi, BCo);
    __m256i Eki = VCHI4(BCi, BCo, BCu);
    __m256i Eko = VCHI4(BCo, BCu, BCa);
    __m256i Eku = VCHI4(BCu, BCa, BCe);

    Abu = VXOR4(Abu, Du);
    BCa = VROL4(Abu, 27);
    Aga = VXOR4(Aga, Da);
    BCe = VROL4(Aga, 36);
    Ake = VXOR4(Ake, De);
    BCi = VROL4(Ake, 10);
    Ami = VXOR4(Ami, Di);
    BCo = VROL4(Ami, 15);
    Aso = VXOR4(Aso, Do);
    BCu = VROL4(Aso, 56);
    __m256i Ema = VCHI4(BCa, BCe, BCi);
    __m256i Eme = VCHI4(BCe, BCi, BCo);
    __m256i Emi = VCHI4(BCi, BCo, BCu);
    __m256i Emo = VCHI4(BCo, BCu, BCa);
    __m256i Emu = VCHI4(BCu, BCa, BCe);

    Abi = VXOR4(Abi, Di);
    BCa = VROL4(Abi, 62);
    Ago = VXOR4(Ago, Do);
    BCe = VROL4(Ago, 55);
    Aku = VXOR4(Aku, Du);
    BCi = VROL4(Aku, 39);
    Ama = VXOR4(Ama, Da);
    BCo = VROL4(Ama, 41);
    Ase = VXOR4(Ase, De);
    BCu = VROL4(Ase, 2);
    __m256i Esa = VCHI4(BCa, BCe, BCi);
    __m256i Ese = VCHI4(BCe, BCi, BCo);
    __m256i Esi = VCHI4(BCi, BCo, BCu);
    __m256i Eso = VCHI4(BCo, BCu, BCa);
    __m256i Esu = VCHI4(BCu, BCa, BCe);

    BCa = VXOR4(VXOR4(VXOR4(VXOR4(Eba, Ega), Eka), Ema), Esa);
    BCe = VXOR4(VXOR4(VXOR4(VXOR4(Ebe, Ege), Eke), Eme), Ese);
    BCi = VXOR4(VXOR4(VXOR4(VXOR4(Ebi, Egi), Eki), Emi), Esi);
    BCo = VXOR4(VXOR4(VXOR4(VXOR4(Ebo, Ego), Eko), Emo), Eso);
    BCu = VXOR4(VXOR4(VXOR4(VXOR4(Ebu, Egu), Eku), Emu), Esu);

    Da = VXOR4(BCu, VROL4(BCe, 1));
    De = VXOR4(BCa, VROL4(BCi, 1));
    Di = VXOR4(BCe, VROL4(BCo, 1));
    Do = VXOR4(BCi, VROL4(BCu, 1));
    Du = VXOR4(BCo, VROL4(BCa, 1));

    Eba = VXOR4(Eba, Da);
    BCa = Eba;
    Ege = VXOR4(Ege, De);
    BCe = VROL4(Ege, 44);
    Eki = VXOR4(Eki, Di);
    BCi = VROL4(Eki, 43);
    Emo = VXOR4(Emo, Do);
    BCo = VROL4(Emo, 21);
    Esu = VXOR4(Esu, Du);
    BCu = VROL4(Esu, 14);
    Aba = VXOR4(VCHI4(BCa, BCe, BCi), _mm256_set1_epi64x((long long)keccak_rc[round + 1]));
    Abe = VCHI4(BCe, BCi, BCo);
    Abi = VCHI4(BCi, BCo, BCu);
    Abo = VCHI4(BCo, BCu, BCa);
    Abu = VCHI4(BCu, BCa, BCe);

    Ebo = VXOR4(Ebo, Do);
    BCa = VROL4(Ebo, 28);
    Egu = VXOR4(Egu, Du);
    BCe = VROL4(Egu, 20);
    Eka = VXOR4(Eka, Da);
    BCi = VROL4(Eka, 3);
    Eme = VXOR4(Eme, De);
    BCo = VROL4(Eme, 45);
    Esi = VXOR4(Esi, Di);
    BCu = VROL4(Esi, 61);
    Aga = VCHI4(BCa, BCe, BCi);
    Age = VCHI4(BCe, BCi, BCo);
    Agi = VCHI4(BCi, BCo, BCu);
    Ago = VCHI4(BCo, BCu, BCa);
    Agu = VCHI4(BCu, BCa, BCe);

    Ebe = VXOR4(Ebe, De);
    BCa = VROL4(Ebe, 1);
    Egi = VXOR4(Egi, Di);
    BCe = VROL4(Egi, 6);
    Eko = VXOR4(Eko, Do);
    BCi = VROL4(Eko, 25);
    Emu = VXOR4(Emu, Du);
    BCo = VROL4(Emu, 8);
    Esa = VXOR4(Esa, Da);
    BCu = VROL4(Esa, 18);
    Aka = VCHI4(BCa, BCe, BCi);
    Ake = VCHI4(BCe, BCi, BCo);
    Aki = VCHI4(BCi, BCo, BCu);
    Ako = VCHI4(BCo, BCu, BCa);
    Aku = VCHI4(BCu, BCa, BCe);

    Ebu = VXOR4(Ebu, Du);
    BCa = VROL4(Ebu, 27);
    Ega = VXOR4(Ega, Da);
    BCe = VROL4(Ega, 36);
    Eke = VXOR4(Eke, De);
    BCi = VROL4(Eke, 10);
    Emi = VXOR4(Emi, Di);
    BCo = VROL4(Emi, 15);
    Eso = VXOR4(Eso, Do);
    BCu = VROL4(Eso, 56);
    Ama = VCHI4(BCa, BCe, BCi);
    Ame = VCHI4(BCe, BCi, BCo);
    Ami = VCHI4(BCi, BCo, BCu);
    Amo = VCHI4(BCo, BCu, BCa);
    Amu = VCHI4(BCu, BCa, BCe);

    Ebi = VXOR4(Ebi, Di);
    BCa = VROL4(Ebi, 62);
    Ego = VXOR4(Ego, Do);
    BCe = VROL4(Ego, 55);
    Eku = VXOR4(Eku, Du);
    BCi = VROL4(Eku, 39);
    Ema = VXOR4(Ema, Da);
    BCo = VROL4(Ema, 41);
    Ese = VXOR4(Ese, De);
    BCu = VROL4(Ese, 2);
    Asa = VCHI4(BCa, BCe, BCi);
    Ase = VCHI4(BCe, BCi, BCo);
    Asi = VCHI4(BCi, BCo, BCu);
    Aso = VCHI4(BCo, BCu, BCa);
    Asu = VCHI4(BCu, BCa, BCe);
  }

  _mm256_storeu_si256((__m256i *)st[0], Aba);
  _mm256_storeu_si256((__m256i *)st[1], Abe);
  _mm256_storeu_si256((__m256i *)st[2], Abi);
  _mm256_storeu_si256((__m256i *)st[3], Abo);
  _mm256_storeu_si256((__m256i *)st[4], Abu);
  _mm256_storeu_si256((__m256i *)st[5], Aga);
  _mm256_storeu_si256((__m256i *)st[6], Age);
  _mm256_storeu_si256((__m256i *)st[7], Agi);
  _mm256_storeu_si256((__m256i *)st[8], Ago);
  _mm256_storeu_si256((__m256i *)st[9], Agu);
  _mm256_storeu_si256((__m256i *)st[10], Aka);
  _mm256_storeu_si256((__m256i *)st[11], Ake);
  _mm256_storeu_si256((__m256i *)st[12], Aki);
  _mm256_storeu_si256((__m256i *)st[13], Ako);
  _mm256_storeu_si256((__m256i *)st[14], Aku);
  _mm256_storeu_si256((__m256i *)st[15], Ama);
  _mm256_storeu_si256((__m256i *)st[16], Ame);
  _mm256_storeu_si256((__m256i *)st[17], Ami);
  _mm256_storeu_si256((__m256i *)st[18], Amo);
  _mm256_storeu_si256((__m256i *)st[19], Amu);
  _mm256_storeu_si256((__m256i *)st[20], Asa);
  _mm256_storeu_si256((__m256i *)st[21], Ase);
  _mm256_storeu_si256((__m256i *)st[22], Asi);
  _mm256_storeu_si256((__m256i *)st[23], Aso);
  _mm256_storeu_si256((__m256i *)st[24], Asu);
}
#undef VXOR4
#undef VROL4
#undef VCHI4
#endif

#if BC_KECCAK_NEON
#define VXOR2(a, b) veorq_u64((a), (b))
#define VROL2(x, r) vsliq_n_u64(vshrq_n_u64((x), 64 - (r)), (x), (r))
#define VCHI2(a, b, c) veorq_u64((a), vbicq_u64((c), (b)))

static void keccak_f1600x2_neon(uint64_t st[25][4], size_t offset) {
  uint64x2_t Aba = vld1q_u64(&st[0][offset]);
  uint64x2_t Abe = vld1q_u64(&st[1][offset]);
  uint64x2_t Abi = vld1q_u64(&st[2][offset]);
  uint64x2_t Abo = vld1q_u64(&st[3][offset]);
  uint64x2_t Abu = vld1q_u64(&st[4][offset]);
  uint64x2_t Aga = vld1q_u64(&st[5][offset]);
  uint64x2_t Age = vld1q_u64(&st[6][offset]);
  uint64x2_t Agi = vld1q_u64(&st[7][offset]);
  uint64x2_t Ago = vld1q_u64(&st[8][offset]);
  uint64x2_t Agu = vld1q_u64(&st[9][offset]);
  uint64x2_t Aka = vld1q_u64(&st[10][offset]);
  uint64x2_t Ake = vld1q_u64(&st[11][offset]);
  uint64x2_t Aki = vld1q_u64(&st[12][offset]);
  uint64x2_t Ako = vld1q_u64(&st[13][offset]);
  uint64x2_t Aku = vld1q_u64(&st[14][offset]);
  uint64x2_t Ama = vld1q_u64(&st[15][offset]);
  uint64x2_t Ame = vld1q_u64(&st[16][offset]);
  uint64x2_t Ami = vld1q_u64(&st[17][offset]);
  uint64x2_t Amo = vld1q_u64(&st[18][offset]);
  uint64x2_t Amu = vld1q_u64(&st[19][offset]);
  uint64x2_t Asa = vld1q_u64(&st[20][offset]);
  uint64x2_t Ase = vld1q_u64(&st[21][offset]);
  uint64x2_t Asi = vld1q_u64(&st[22][offset]);
  uint64x2_t Aso = vld1q_u64(&st[23][offset]);
  uint64x2_t Asu = vld1q_u64(&st[24][offset]);

  for (unsigned round = 0; round < 24; round += 2) {
    uint64x2_t BCa = VXOR2(VXOR2(VXOR2(VXOR2(Aba, Aga), Aka), Ama), Asa);
    uint64x2_t BCe = VXOR2(VXOR2(VXOR2(VXOR2(Abe, Age), Ake), Ame), Ase);
    uint64x2_t BCi = VXOR2(VXOR2(VXOR2(VXOR2(Abi, Agi), Aki), Ami), Asi);
    uint64x2_t BCo = VXOR2(VXOR2(VXOR2(VXOR2(Abo, Ago), Ako), Amo), Aso);
    uint64x2_t BCu = VXOR2(VXOR2(VXOR2(VXOR2(Abu, Agu), Aku), Amu), Asu);

    uint64x2_t Da = VXOR2(BCu, VROL2(BCe, 1));
    uint64x2_t De = VXOR2(BCa, VROL2(BCi, 1));
    uint64x2_t Di = VXOR2(BCe, VROL2(BCo, 1));
    uint64x2_t Do = VXOR2(BCi, VROL2(BCu, 1));
    uint64x2_t Du = VXOR2(BCo, VROL2(BCa, 1));

    Aba = VXOR2(Aba, Da);
    BCa = Aba;
    Age = VXOR2(Age, De);
    BCe = VROL2(Age, 44);
    Aki = VXOR2(Aki, Di);
    BCi = VROL2(Aki, 43);
    Amo = VXOR2(Amo, Do);
    BCo = VROL2(Amo, 21);
    Asu = VXOR2(Asu, Du);
    BCu = VROL2(Asu, 14);
    uint64x2_t Eba = VXOR2(VCHI2(BCa, BCe, BCi), vdupq_n_u64(keccak_rc[round]));
    uint64x2_t Ebe = VCHI2(BCe, BCi, BCo);
    uint64x2_t Ebi = VCHI2(BCi, BCo, BCu);
    uint64x2_t Ebo = VCHI2(BCo, BCu, BCa);
    uint64x2_t Ebu = VCHI2(BCu, BCa, BCe);

    Abo = VXOR2(Abo, Do);
    BCa = VROL2(Abo, 28);
    Agu = VXOR2(Agu, Du);
    BCe = VROL2(Agu, 20);
    Aka = VXOR2(Aka, Da);
    BCi = VROL2(Aka, 3);
    Ame = VXOR2(Ame, De);
    BCo = VROL2(Ame, 45);
    Asi = VXOR2(Asi, Di);
    BCu = VROL2(Asi, 61);
    uint64x2_t Ega = VCHI2(BCa, BCe, BCi);
    uint64x2_t Ege = VCHI2(BCe, BCi, BCo);
    uint64x2_t Egi = VCHI2(BCi, BCo, BCu);
    uint64x2_t Ego = VCHI2(BCo, BCu, BCa);
    uint64x2_t Egu = VCHI2(BCu, BCa, BCe);

    Abe = VXOR2(Abe, De);
    BCa = VROL2(Abe, 1);
    Agi = VXOR2(Agi, Di);
    BCe = VROL2(Agi, 6);
    Ako = VXOR2(Ako, Do);
    BCi = VROL2(Ako, 25);
    Amu = VXOR2(Amu, Du);
    BCo = VROL2(Amu, 8);
    Asa = VXOR2(Asa, Da);
    BCu = VROL2(Asa, 18);
    uint64x2_t Eka = VCHI2(BCa, BCe, BCi);
    uint64x2_t Eke = VCHI2(BCe, BCi, BCo);
    uint64x2_t Eki = VCHI2(BCi, BCo, BCu);
    uint64x2_t Eko = VCHI2(BCo, BCu, BCa);
    uint64x2_t Eku = VCHI2(BCu, BCa, BCe);

    Abu = VXOR2(Abu, Du);
    BCa = VROL2(Abu, 27);
    Aga = VXOR2(Aga, Da);
    BCe = VROL2(Aga, 36);
    Ake = VXOR2(Ake, De);
    BCi = VROL2(Ake, 10);
    Ami = VXOR2(Ami, Di);
    BCo = VROL2(Ami, 15);
    Aso = VXOR2(Aso, Do);
    BCu = VROL2(Aso, 56);
    uint64x2_t Ema = VCHI2(BCa, BCe, BCi);
    uint64x2_t Eme = VCHI2(BCe, BCi, BCo);
    uint64x2_t Emi = VCHI2(BCi, BCo, BCu);
    uint64x2_t Emo = VCHI2(BCo, BCu, BCa);
    uint64x2_t Emu = VCHI2(BCu, BCa, BCe);

    Abi = VXOR2(Abi, Di);
    BCa = VROL2(Abi, 62);
    Ago = VXOR2(Ago, Do);
    BCe = VROL2(Ago, 55);
    Aku = VXOR2(Aku, Du);
    BCi = VROL2(Aku, 39);
    Ama = VXOR2(Ama, Da);
    BCo = VROL2(Ama, 41);
    Ase = VXOR2(Ase, De);
    BCu = VROL2(Ase, 2);
    uint64x2_t Esa = VCHI2(BCa, BCe, BCi);
    uint64x2_t Ese = VCHI2(BCe, BCi, BCo);
    uint64x2_t Esi = VCHI2(BCi, BCo, BCu);
    uint64x2_t Eso = VCHI2(BCo, BCu, BCa);
    uint64x2_t Esu = VCHI2(BCu, BCa, BCe);

    BCa = VXOR2(VXOR2(VXOR2(VXOR2(Eba, Ega), Eka), Ema), Esa);
    BCe = VXOR2(VXOR2(VXOR2(VXOR2(Ebe, Ege), Eke), Eme), Ese);
    BCi = VXOR2(VXOR2(VXOR2(VXOR2(Ebi, Egi), Eki), Emi), Esi);
    BCo = VXOR2(VXOR2(VXOR2(VXOR2(Ebo, Ego), Eko), Emo), Eso);
    BCu = VXOR2(VXOR2(VXOR2(VXOR2(Ebu, Egu), Eku), Emu), Esu);

    Da = VXOR2(BCu, VROL2(BCe, 1));
    De = VXOR2(BCa, VROL2(BCi, 1));
    Di = VXOR2(BCe, VROL2(BCo, 1));
    Do = VXOR2(BCi, VROL2(BCu, 1));
    Du = VXOR2(BCo, VROL2(BCa, 1));

    Eba = VXOR2(Eba, Da);
    BCa = Eba;
    Ege = VXOR2(Ege, De);
    BCe = VROL2(Ege, 44);
    Eki = VXOR2(Eki, Di);
    BCi = VROL2(Eki, 43);
    Emo = VXOR2(Emo, Do);
    BCo = VROL2(Emo, 21);
    Esu = VXOR2(Esu, Du);
    BCu = VROL2(Esu, 14);
    Aba = VXOR2(VCHI2(BCa, BCe, BCi), vdupq_n_u64(keccak_rc[round + 1]));
    Abe = VCHI2(BCe, BCi, BCo);
    Abi = VCHI2(BCi, BCo, BCu);
    Abo = VCHI2(BCo, BCu, BCa);
    Abu = VCHI2(BCu, BCa, BCe);

    Ebo = VXOR2(Ebo, Do);
    BCa = VROL2(Ebo, 28);
    Egu = VXOR2(Egu, Du);
    BCe = VROL2(Egu, 20);
    Eka = VXOR2(Eka, Da);
    BCi = VROL2(Eka, 3);
    Eme = VXOR2(Eme, De);
    BCo = VROL2(Eme, 45);
    Esi = VXOR2(Esi, Di);
    BCu = VROL2(Esi, 61);
    Aga = VCHI2(BCa, BCe, BCi);
    Age = VCHI2(BCe, BCi, BCo);
    Agi = VCHI2(BCi, BCo, BCu);
    Ago = VCHI2(BCo, BCu, BCa);
    Agu = VCHI2(BCu, BCa, BCe);

    Ebe = VXOR2(Ebe, De);
    BCa = VROL2(Ebe, 1);
    Egi = VXOR2(Egi, Di);
    BCe = VROL2(Egi, 6);
    Eko = VXOR2(Eko, Do);
    BCi = VROL2(Eko, 25);
    Emu = VXOR2(Emu, Du);
    BCo = VROL2(Emu, 8);
    Esa = VXOR2(Esa, Da);
    BCu = VROL2(Esa, 18);
    Aka = VCHI2(BCa, BCe, BCi);
    Ake = VCHI2(BCe, BCi, BCo);
    Aki = VCHI2(BCi, BCo, BCu);
    Ako = VCHI2(BCo, BCu, BCa);
    Aku = VCHI2(BCu, BCa, BCe);

    Ebu = VXOR2(Ebu, Du);
    BCa = VROL2(Ebu, 27);
    Ega = VXOR2(Ega, Da);
    BCe = VROL2(Ega, 36);
    Eke = VXOR2(Eke, De);
    BCi = VROL2(Eke, 10);
    Emi = VXOR2(Emi, Di);
    BCo = VROL2(Emi, 15);
    Eso = VXOR2(Eso, Do);
    BCu = VROL2(Eso, 56);
    Ama = VCHI2(BCa, BCe, BCi);
    Ame = VCHI2(BCe, BCi, BCo);
    Ami = VCHI2(BCi, BCo, BCu);
    Amo = VCHI2(BCo, BCu, BCa);
    Amu = VCHI2(BCu, BCa, BCe);

    Ebi = VXOR2(Ebi, Di);
    BCa = VROL2(Ebi, 62);
    Ego = VXOR2(Ego, Do);
    BCe = VROL2(Ego, 55);
    Eku = VXOR2(Eku, Du);
    BCi = VROL2(Eku, 39);
    Ema = VXOR2(Ema, Da);
    BCo = VROL2(Ema, 41);
    Ese = VXOR2(Ese, De);
    BCu = VROL2(Ese, 2);
    Asa = VCHI2(BCa, BCe, BCi);
    Ase = VCHI2(BCe, BCi, BCo);
    Asi = VCHI2(BCi, BCo, BCu);
    Aso = VCHI2(BCo, BCu, BCa);
    Asu = VCHI2(BCu, BCa, BCe);
  }

  vst1q_u64(&st[0][offset], Aba);
  vst1q_u64(&st[1][offset], Abe);
  vst1q_u64(&st[2][offset], Abi);
  vst1q_u64(&st[3][offset], Abo);
  vst1q_u64(&st[4][offset], Abu);
  vst1q_u64(&st[5][offset], Aga);
  vst1q_u64(&st[6][offset], Age);
  vst1q_u64(&st[7][offset], Agi);
  vst1q_u64(&st[8][offset], Ago);
  vst1q_u64(&st[9][offset], Agu);
  vst1q_u64(&st[10][offset], Aka);
  vst1q_u64(&st[11][offset], Ake);
  vst1q_u64(&st[12][offset], Aki);
  vst1q_u64(&st[13][offset], Ako);
  vst1q_u64(&st[14][offset], Aku);
  vst1q_u64(&st[15][offset], Ama);
  vst1q_u64(&st[16][offset], Ame);
  vst1q_u64(&st[17][offset], Ami);
  vst1q_u64(&st[18][offset], Amo);
  vst1q_u64(&st[19][offset], Amu);
  vst1q_u64(&st[20][offset], Asa);
  vst1q_u64(&st[21][offset], Ase);
  vst1q_u64(&st[22][offset], Asi);
  vst1q_u64(&st[23][offset], Aso);
  vst1q_u64(&st[24][offset], Asu);
}
#undef VXOR2
#undef VROL2
#undef VCHI2
#endif

static void keccak_f1600x4(uint64_t st[25][4]) {
#if BC_KECCAK_X86_SIMD
  if (__builtin_cpu_supports("avx2")) {
    keccak_f1600x4_avx2(st);
    return;
  }
#elif BC_KECCAK_NEON
  keccak_f1600x2_neon(st, 0);
  keccak_f1600x2_neon(st, 2);
  return;
#endif
  uint64_t lane[25];
  for (size_t k = 0; k < 4; k++) {
    for (size_t i = 0; i < 25; i++) lane[i] = st[i][k];
    keccak_f1600(lane);
    for (size_t i = 0; i < 25; i++) st[i][k] = lane[i];
  }
  bc_volatile_zero((uint8_t *)lane, sizeof lane);
}

static inline void xor_byte(uint64_t state[25], size_t byte_pos, uint8_t b) {
  state[byte_pos >> 3] ^= (uint64_t)b << ((byte_pos & 7u) * 8u);
}

static inline uint8_t get_byte(const uint64_t state[25], size_t byte_pos) {
  return (uint8_t)(state[byte_pos >> 3] >> ((byte_pos & 7u) * 8u));
}

void bc_keccak_init(struct bc_keccak_ctx *ctx, size_t rate, uint8_t domain) {
  memset(ctx->state, 0, sizeof ctx->state);
  ctx->rate = rate;
  ctx->pos = 0;
  ctx->domain = domain;
  ctx->finalized = 0;
}

void bc_keccak_absorb(struct bc_keccak_ctx *ctx, const uint8_t *data, size_t len) {
  if (len == 0) return;

  while (len > 0 && (ctx->pos & 7u) != 0) {
    xor_byte(ctx->state, ctx->pos++, *data++);
    len--;
    if (ctx->pos == ctx->rate) {
      keccak_f1600(ctx->state);
      ctx->pos = 0;
    }
  }

  if (ctx->pos == 0 && len >= ctx->rate) {
    size_t words = ctx->rate >> 3;
    do {
      for (size_t i = 0; i < words; i++) ctx->state[i] ^= load64_le(data + i * 8);
      keccak_f1600(ctx->state);
      data += ctx->rate;
      len -= ctx->rate;
    } while (len >= ctx->rate);
  }

  while (len >= 8) {
    ctx->state[ctx->pos >> 3] ^= load64_le(data);
    data += 8;
    len -= 8;
    ctx->pos += 8;
    if (ctx->pos == ctx->rate) {
      keccak_f1600(ctx->state);
      ctx->pos = 0;
    }
  }

  while (len > 0) {
    xor_byte(ctx->state, ctx->pos++, *data++);
    len--;
    if (ctx->pos == ctx->rate) {
      keccak_f1600(ctx->state);
      ctx->pos = 0;
    }
  }
}

void bc_keccak_finalize(struct bc_keccak_ctx *ctx) {
  if (ctx->finalized) return;
  xor_byte(ctx->state, ctx->pos, ctx->domain);
  xor_byte(ctx->state, ctx->rate - 1, 0x80);
  keccak_f1600(ctx->state);
  ctx->pos = 0;
  ctx->finalized = 1;
}

void bc_keccak_squeeze(struct bc_keccak_ctx *ctx, uint8_t *out, size_t len) {
  if (!ctx->finalized) bc_keccak_finalize(ctx);
  if (len == 0) return;

  while (len > 0 && (ctx->pos & 7u) != 0) {
    if (ctx->pos == ctx->rate) {
      keccak_f1600(ctx->state);
      ctx->pos = 0;
      break;
    }
    *out++ = get_byte(ctx->state, ctx->pos++);
    len--;
  }

  if (len >= ctx->rate && (ctx->pos == 0 || ctx->pos == ctx->rate)) {
    size_t words = ctx->rate >> 3;
    if (ctx->pos == ctx->rate) {
      keccak_f1600(ctx->state);
      ctx->pos = 0;
    }
    for (;;) {
      for (size_t i = 0; i < words; i++) store64_le(out + i * 8, ctx->state[i]);
      out += ctx->rate;
      len -= ctx->rate;
      if (len < ctx->rate) {
        ctx->pos = ctx->rate;
        break;
      }
      keccak_f1600(ctx->state);
    }
  }

  while (len >= 8) {
    if (ctx->pos == ctx->rate) {
      keccak_f1600(ctx->state);
      ctx->pos = 0;
    }
    store64_le(out, ctx->state[ctx->pos >> 3]);
    out += 8;
    len -= 8;
    ctx->pos += 8;
  }

  while (len > 0) {
    if (ctx->pos == ctx->rate) {
      keccak_f1600(ctx->state);
      ctx->pos = 0;
    }
    *out++ = get_byte(ctx->state, ctx->pos++);
    len--;
  }
}

void bc_keccak_clear(struct bc_keccak_ctx *ctx) { bc_volatile_zero((uint8_t *)ctx, sizeof *ctx); }

void bc_keccak_x4_absorb_once(struct bc_keccak_x4_ctx *ctx, size_t rate, uint8_t domain, const uint8_t *in0,
                              const uint8_t *in1, const uint8_t *in2, const uint8_t *in3, size_t len) {
  memset(ctx->state, 0, sizeof ctx->state);
  ctx->rate = rate;
  ctx->domain = domain;
  size_t words = rate >> 3;

  while (len >= rate) {
    for (size_t i = 0; i < words; i++) {
      ctx->state[i][0] ^= load64_le(in0 + i * 8);
      ctx->state[i][1] ^= load64_le(in1 + i * 8);
      ctx->state[i][2] ^= load64_le(in2 + i * 8);
      ctx->state[i][3] ^= load64_le(in3 + i * 8);
    }
    keccak_f1600x4(ctx->state);
    in0 += rate;
    in1 += rate;
    in2 += rate;
    in3 += rate;
    len -= rate;
  }

  size_t pos = 0;
  while (len >= 8) {
    size_t w = pos >> 3;
    ctx->state[w][0] ^= load64_le(in0);
    ctx->state[w][1] ^= load64_le(in1);
    ctx->state[w][2] ^= load64_le(in2);
    ctx->state[w][3] ^= load64_le(in3);
    in0 += 8;
    in1 += 8;
    in2 += 8;
    in3 += 8;
    pos += 8;
    len -= 8;
  }

  while (len > 0) {
    size_t w = pos >> 3;
    unsigned shift = (unsigned)((pos & 7u) * 8u);
    ctx->state[w][0] ^= (uint64_t)(*in0++) << shift;
    ctx->state[w][1] ^= (uint64_t)(*in1++) << shift;
    ctx->state[w][2] ^= (uint64_t)(*in2++) << shift;
    ctx->state[w][3] ^= (uint64_t)(*in3++) << shift;
    pos++;
    len--;
  }

  size_t dw = pos >> 3;
  uint64_t dval = (uint64_t)domain << ((pos & 7u) * 8u);
  ctx->state[dw][0] ^= dval;
  ctx->state[dw][1] ^= dval;
  ctx->state[dw][2] ^= dval;
  ctx->state[dw][3] ^= dval;

  size_t lw = (rate - 1) >> 3;
  uint64_t lval = (uint64_t)0x80u << (((rate - 1) & 7u) * 8u);
  ctx->state[lw][0] ^= lval;
  ctx->state[lw][1] ^= lval;
  ctx->state[lw][2] ^= lval;
  ctx->state[lw][3] ^= lval;
}

void bc_keccak_x4_squeeze_blocks(struct bc_keccak_x4_ctx *ctx, uint8_t *out0, uint8_t *out1, uint8_t *out2, uint8_t *out3,
                                 size_t nblocks) {
  size_t words = ctx->rate >> 3;
  while (nblocks-- > 0) {
    keccak_f1600x4(ctx->state);
    for (size_t i = 0; i < words; i++) {
      store64_le(out0 + i * 8, ctx->state[i][0]);
      store64_le(out1 + i * 8, ctx->state[i][1]);
      store64_le(out2 + i * 8, ctx->state[i][2]);
      store64_le(out3 + i * 8, ctx->state[i][3]);
    }
    out0 += ctx->rate;
    out1 += ctx->rate;
    out2 += ctx->rate;
    out3 += ctx->rate;
  }
}

void bc_keccak_x4_clear(struct bc_keccak_x4_ctx *ctx) { bc_volatile_zero((uint8_t *)ctx, sizeof *ctx); }

void bc_sha3_256_raw(const uint8_t *data, size_t len, uint8_t out[32]) {
  struct bc_keccak_ctx ctx;
  bc_keccak_init(&ctx, BC_KECCAK_RATE_SHA3_256, BC_KECCAK_DOMAIN_SHA3);
  if (len != 0) bc_keccak_absorb(&ctx, data, len);
  bc_keccak_squeeze(&ctx, out, 32);
  bc_keccak_clear(&ctx);
}

void bc_sha3_512_raw(const uint8_t *data, size_t len, uint8_t out[64]) {
  struct bc_keccak_ctx ctx;
  bc_keccak_init(&ctx, BC_KECCAK_RATE_SHA3_512, BC_KECCAK_DOMAIN_SHA3);
  if (len != 0) bc_keccak_absorb(&ctx, data, len);
  bc_keccak_squeeze(&ctx, out, 64);
  bc_keccak_clear(&ctx);
}

void bc_shake256_raw(const uint8_t *data, size_t len, uint8_t *out, size_t out_len) {
  struct bc_keccak_ctx ctx;
  bc_keccak_init(&ctx, BC_KECCAK_RATE_SHAKE256, BC_KECCAK_DOMAIN_SHAKE);
  if (len != 0) bc_keccak_absorb(&ctx, data, len);
  if (out_len != 0) bc_keccak_squeeze(&ctx, out, out_len);
  bc_keccak_clear(&ctx);
}

/* FFI entrypoints for Blood. */
int bc_sha3_256(const uint8_t *data, size_t len, uint8_t *out, size_t out_len) {
  if (out == NULL || out_len != 32 || (len != 0 && data == NULL)) return BC_ERR_INVALID;
  bc_sha3_256_raw(data, len, out);
  return BC_OK;
}

int bc_shake256(const uint8_t *data, size_t len, uint8_t *out, size_t out_len) {
  if ((len != 0 && data == NULL) || (out_len != 0 && out == NULL)) return BC_ERR_INVALID;
  bc_shake256_raw(data, len, out, out_len);
  return BC_OK;
}
