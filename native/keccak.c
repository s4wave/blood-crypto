/* Portable ISO C11 Keccak-f[1600], SHA3-256, SHA3-512, SHAKE128, and SHAKE256.
 *
 * Runs identically on native targets and freestanding wasm32-unknown-unknown
 * with zero OS headers and zero JS host calls.
 */
#include "keccak.h"
#include "api.h"

#include <string.h>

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

/* Lane-unrolled 24-round Keccak-f[1600] with compile-time constant rotations. */
static void keccak_f1600(uint64_t st[25]) {
  uint64_t Aba = st[0], Abe = st[1], Abi = st[2], Abo = st[3], Abu = st[4];
  uint64_t Aga = st[5], Age = st[6], Agi = st[7], Ago = st[8], Agu = st[9];
  uint64_t Aka = st[10], Ake = st[11], Aki = st[12], Ako = st[13], Aku = st[14];
  uint64_t Ama = st[15], Ame = st[16], Ami = st[17], Amo = st[18], Amu = st[19];
  uint64_t Asa = st[20], Ase = st[21], Asi = st[22], Aso = st[23], Asu = st[24];

  for (unsigned round = 0; round < 24; round += 2) {
    uint64_t BCa = Aba ^ Aga ^ Aka ^ Ama ^ Asa;
    uint64_t BCe = Abe ^ Age ^ Ake ^ Ame ^ Ase;
    uint64_t BCi = Abi ^ Agi ^ Aki ^ Ami ^ Asi;
    uint64_t BCo = Abo ^ Ago ^ Ako ^ Amo ^ Aso;
    uint64_t BCu = Abu ^ Agu ^ Aku ^ Amu ^ Asu;

    uint64_t Da = BCu ^ rotl64(BCe, 1);
    uint64_t De = BCa ^ rotl64(BCi, 1);
    uint64_t Di = BCe ^ rotl64(BCo, 1);
    uint64_t Do = BCi ^ rotl64(BCu, 1);
    uint64_t Du = BCo ^ rotl64(BCa, 1);

    Aba ^= Da;
    BCa = Aba;
    Age ^= De;
    BCe = rotl64(Age, 44);
    Aki ^= Di;
    BCi = rotl64(Aki, 43);
    Amo ^= Do;
    BCo = rotl64(Amo, 21);
    Asu ^= Du;
    BCu = rotl64(Asu, 14);
    uint64_t Eba = BCa ^ ((~BCe) & BCi) ^ keccak_rc[round];
    uint64_t Ebe = BCe ^ ((~BCi) & BCo);
    uint64_t Ebi = BCi ^ ((~BCo) & BCu);
    uint64_t Ebo = BCo ^ ((~BCu) & BCa);
    uint64_t Ebu = BCu ^ ((~BCa) & BCe);

    Abo ^= Do;
    BCa = rotl64(Abo, 28);
    Agu ^= Du;
    BCe = rotl64(Agu, 20);
    Aka ^= Da;
    BCi = rotl64(Aka, 3);
    Ame ^= De;
    BCo = rotl64(Ame, 45);
    Asi ^= Di;
    BCu = rotl64(Asi, 61);
    uint64_t Ega = BCa ^ ((~BCe) & BCi);
    uint64_t Ege = BCe ^ ((~BCi) & BCo);
    uint64_t Egi = BCi ^ ((~BCo) & BCu);
    uint64_t Ego = BCo ^ ((~BCu) & BCa);
    uint64_t Egu = BCu ^ ((~BCa) & BCe);

    Abe ^= De;
    BCa = rotl64(Abe, 1);
    Agi ^= Di;
    BCe = rotl64(Agi, 6);
    Ako ^= Do;
    BCi = rotl64(Ako, 25);
    Amu ^= Du;
    BCo = rotl64(Amu, 8);
    Asa ^= Da;
    BCu = rotl64(Asa, 18);
    uint64_t Eka = BCa ^ ((~BCe) & BCi);
    uint64_t Eke = BCe ^ ((~BCi) & BCo);
    uint64_t Eki = BCi ^ ((~BCo) & BCu);
    uint64_t Eko = BCo ^ ((~BCu) & BCa);
    uint64_t Eku = BCu ^ ((~BCa) & BCe);

    Abu ^= Du;
    BCa = rotl64(Abu, 27);
    Aga ^= Da;
    BCe = rotl64(Aga, 36);
    Ake ^= De;
    BCi = rotl64(Ake, 10);
    Ami ^= Di;
    BCo = rotl64(Ami, 15);
    Aso ^= Do;
    BCu = rotl64(Aso, 56);
    uint64_t Ema = BCa ^ ((~BCe) & BCi);
    uint64_t Eme = BCe ^ ((~BCi) & BCo);
    uint64_t Emi = BCi ^ ((~BCo) & BCu);
    uint64_t Emo = BCo ^ ((~BCu) & BCa);
    uint64_t Emu = BCu ^ ((~BCa) & BCe);

    Abi ^= Di;
    BCa = rotl64(Abi, 62);
    Ago ^= Do;
    BCe = rotl64(Ago, 55);
    Aku ^= Du;
    BCi = rotl64(Aku, 39);
    Ama ^= Da;
    BCo = rotl64(Ama, 41);
    Ase ^= De;
    BCu = rotl64(Ase, 2);
    uint64_t Esa = BCa ^ ((~BCe) & BCi);
    uint64_t Ese = BCe ^ ((~BCi) & BCo);
    uint64_t Esi = BCi ^ ((~BCo) & BCu);
    uint64_t Eso = BCo ^ ((~BCu) & BCa);
    uint64_t Esu = BCu ^ ((~BCa) & BCe);

    BCa = Eba ^ Ega ^ Eka ^ Ema ^ Esa;
    BCe = Ebe ^ Ege ^ Eke ^ Eme ^ Ese;
    BCi = Ebi ^ Egi ^ Eki ^ Emi ^ Esi;
    BCo = Ebo ^ Ego ^ Eko ^ Emo ^ Eso;
    BCu = Ebu ^ Egu ^ Eku ^ Emu ^ Esu;

    Da = BCu ^ rotl64(BCe, 1);
    De = BCa ^ rotl64(BCi, 1);
    Di = BCe ^ rotl64(BCo, 1);
    Do = BCi ^ rotl64(BCu, 1);
    Du = BCo ^ rotl64(BCa, 1);

    Eba ^= Da;
    BCa = Eba;
    Ege ^= De;
    BCe = rotl64(Ege, 44);
    Eki ^= Di;
    BCi = rotl64(Eki, 43);
    Emo ^= Do;
    BCo = rotl64(Emo, 21);
    Esu ^= Du;
    BCu = rotl64(Esu, 14);
    Aba = BCa ^ ((~BCe) & BCi) ^ keccak_rc[round + 1];
    Abe = BCe ^ ((~BCi) & BCo);
    Abi = BCi ^ ((~BCo) & BCu);
    Abo = BCo ^ ((~BCu) & BCa);
    Abu = BCu ^ ((~BCa) & BCe);

    Ebo ^= Do;
    BCa = rotl64(Ebo, 28);
    Egu ^= Du;
    BCe = rotl64(Egu, 20);
    Eka ^= Da;
    BCi = rotl64(Eka, 3);
    Eme ^= De;
    BCo = rotl64(Eme, 45);
    Esi ^= Di;
    BCu = rotl64(Esi, 61);
    Aga = BCa ^ ((~BCe) & BCi);
    Age = BCe ^ ((~BCi) & BCo);
    Agi = BCi ^ ((~BCo) & BCu);
    Ago = BCo ^ ((~BCu) & BCa);
    Agu = BCu ^ ((~BCa) & BCe);

    Ebe ^= De;
    BCa = rotl64(Ebe, 1);
    Egi ^= Di;
    BCe = rotl64(Egi, 6);
    Eko ^= Do;
    BCi = rotl64(Eko, 25);
    Emu ^= Du;
    BCo = rotl64(Emu, 8);
    Esa ^= Da;
    BCu = rotl64(Esa, 18);
    Aka = BCa ^ ((~BCe) & BCi);
    Ake = BCe ^ ((~BCi) & BCo);
    Aki = BCi ^ ((~BCo) & BCu);
    Ako = BCo ^ ((~BCu) & BCa);
    Aku = BCu ^ ((~BCa) & BCe);

    Ebu ^= Du;
    BCa = rotl64(Ebu, 27);
    Ega ^= Da;
    BCe = rotl64(Ega, 36);
    Eke ^= De;
    BCi = rotl64(Eke, 10);
    Emi ^= Di;
    BCo = rotl64(Emi, 15);
    Eso ^= Do;
    BCu = rotl64(Eso, 56);
    Ama = BCa ^ ((~BCe) & BCi);
    Ame = BCe ^ ((~BCi) & BCo);
    Ami = BCi ^ ((~BCo) & BCu);
    Amo = BCo ^ ((~BCu) & BCa);
    Amu = BCu ^ ((~BCa) & BCe);

    Ebi ^= Di;
    BCa = rotl64(Ebi, 62);
    Ego ^= Do;
    BCe = rotl64(Ego, 55);
    Eku ^= Du;
    BCi = rotl64(Eku, 39);
    Ema ^= Da;
    BCo = rotl64(Ema, 41);
    Ese ^= De;
    BCu = rotl64(Ese, 2);
    Asa = BCa ^ ((~BCe) & BCi);
    Ase = BCe ^ ((~BCi) & BCo);
    Asi = BCi ^ ((~BCo) & BCu);
    Aso = BCo ^ ((~BCu) & BCa);
    Asu = BCu ^ ((~BCa) & BCe);
  }

  st[0] = Aba;
  st[1] = Abe;
  st[2] = Abi;
  st[3] = Abo;
  st[4] = Abu;
  st[5] = Aga;
  st[6] = Age;
  st[7] = Agi;
  st[8] = Ago;
  st[9] = Agu;
  st[10] = Aka;
  st[11] = Ake;
  st[12] = Aki;
  st[13] = Ako;
  st[14] = Aku;
  st[15] = Ama;
  st[16] = Ame;
  st[17] = Ami;
  st[18] = Amo;
  st[19] = Amu;
  st[20] = Asa;
  st[21] = Ase;
  st[22] = Asi;
  st[23] = Aso;
  st[24] = Asu;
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
