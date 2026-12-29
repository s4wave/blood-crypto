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

static const unsigned keccak_rot[24] = {
    1,  3,  6,  10, 15, 21, 28, 36, 45, 55, 2,  14,
    27, 41, 56, 8,  25, 43, 62, 18, 39, 61, 20, 44,
};

static const unsigned keccak_piln[24] = {
    10, 7,  11, 17, 18, 3, 5,  16, 8,  21, 24, 4,
    15, 23, 19, 13, 12, 2, 20, 14, 22, 9,  6,  1,
};

static inline uint64_t rotl64(uint64_t x, unsigned r) { return (x << r) | (x >> (64u - r)); }

static void keccak_f1600(uint64_t st[25]) {
  for (unsigned round = 0; round < 24; round++) {
    uint64_t bc[5];
    for (unsigned i = 0; i < 5; i++) {
      bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
    }
    for (unsigned i = 0; i < 5; i++) {
      uint64_t t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
      for (unsigned j = 0; j < 25; j += 5) st[j + i] ^= t;
    }

    uint64_t t = st[1];
    for (unsigned i = 0; i < 24; i++) {
      unsigned j = keccak_piln[i];
      bc[0] = st[j];
      st[j] = rotl64(t, keccak_rot[i]);
      t = bc[0];
    }

    for (unsigned j = 0; j < 25; j += 5) {
      for (unsigned i = 0; i < 5; i++) bc[i] = st[j + i];
      for (unsigned i = 0; i < 5; i++) st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
    }

    st[0] ^= keccak_rc[round];
  }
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
  for (size_t i = 0; i < len; i++) {
    xor_byte(ctx->state, ctx->pos, data[i]);
    ctx->pos++;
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
  for (size_t i = 0; i < len; i++) {
    if (ctx->pos == ctx->rate) {
      keccak_f1600(ctx->state);
      ctx->pos = 0;
    }
    out[i] = get_byte(ctx->state, ctx->pos);
    ctx->pos++;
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
