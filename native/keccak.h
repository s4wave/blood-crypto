/* Portable ISO C11 Keccak-f[1600], SHA3-256, SHA3-512, SHAKE128, and SHAKE256.
 *
 * Compiles with zero OS or POSIX headers on native targets and wasm32-unknown-unknown.
 */
#ifndef BLOOD_CRYPTO_KECCAK_H
#define BLOOD_CRYPTO_KECCAK_H

#include <stddef.h>
#include <stdint.h>

enum {
  BC_KECCAK_RATE_SHA3_256 = 136,
  BC_KECCAK_RATE_SHA3_512 = 72,
  BC_KECCAK_RATE_SHAKE128 = 168,
  BC_KECCAK_RATE_SHAKE256 = 136,
  BC_KECCAK_DOMAIN_SHA3 = 0x06,
  BC_KECCAK_DOMAIN_SHAKE = 0x1f
};

struct bc_keccak_ctx {
  uint64_t state[25];
  size_t rate;
  size_t pos;
  uint8_t domain;
  int finalized;
};

struct bc_keccak_x4_ctx {
  uint64_t state[25][4];
  size_t rate;
  uint8_t domain;
};

void bc_keccak_init(struct bc_keccak_ctx *ctx, size_t rate, uint8_t domain);
void bc_keccak_absorb(struct bc_keccak_ctx *ctx, const uint8_t *data, size_t len);
void bc_keccak_finalize(struct bc_keccak_ctx *ctx);
void bc_keccak_squeeze(struct bc_keccak_ctx *ctx, uint8_t *out, size_t len);
void bc_keccak_clear(struct bc_keccak_ctx *ctx);

void bc_keccak_x4_absorb_once(struct bc_keccak_x4_ctx *ctx, size_t rate, uint8_t domain, const uint8_t *in0,
                              const uint8_t *in1, const uint8_t *in2, const uint8_t *in3, size_t len);
void bc_keccak_x4_squeeze_blocks(struct bc_keccak_x4_ctx *ctx, uint8_t *out0, uint8_t *out1, uint8_t *out2, uint8_t *out3,
                                 size_t nblocks);
void bc_keccak_x4_clear(struct bc_keccak_x4_ctx *ctx);

void bc_sha3_256_raw(const uint8_t *data, size_t len, uint8_t out[32]);
void bc_sha3_512_raw(const uint8_t *data, size_t len, uint8_t out[64]);
void bc_shake256_raw(const uint8_t *data, size_t len, uint8_t *out, size_t out_len);

#endif
