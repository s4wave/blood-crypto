/* Portable ISO C11 FIPS 204 ML-DSA-65 implementation.
 *
 * Parameter set: k=6, l=5, eta=4, gamma1=2^19, gamma2=(q-1)/32,
 * lambda=192, tau=49, omega=55, q=8380417.
 *
 * Constant-time Montgomery arithmetic and rejection bounds checking.
 * Compiles with zero OS headers on native targets and wasm32-unknown-unknown.
 */
#include "api.h"
#include "keccak.h"
#include "pq_alloc.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum {
  MLDSA_N = 256,
  MLDSA_K = 6,
  MLDSA_L = 5,
  MLDSA_ETA = 4,
  MLDSA_TAU = 49,
  MLDSA_OMEGA = 55,
  MLDSA_BETA = MLDSA_TAU * MLDSA_ETA,
  MLDSA_Q = 8380417u,
  MLDSA_RR = 2365951u,
  MLDSA_ONE = 4193792u,
  MLDSA_MINUS_ONE = 4186625u,
  MLDSA_INV_N = 16382u,
  MLDSA_GAMMA1 = 1u << 19,
  MLDSA_GAMMA2 = (MLDSA_Q - 1u) / 32u,
  MLDSA_SEED_SIZE = 32,
  MLDSA_PK_SIZE = 1952,
  MLDSA_SIG_SIZE = 3309,
  MLDSA_CH_SIZE = 48,
  MLDSA_Z_POLY_BYTES = 640,
  MLDSA_MAX_CTX_LEN = 255
};

/* -q^-1 mod 2^32 (stored as uint32_t rather than enum for strict ISO C11). */
static const uint32_t MLDSA_Q_NEG_INV = 4236238847u;

typedef struct {
  uint32_t c[MLDSA_N];
} mldsa_poly;

/* zeta^BitRev8(k) * R mod q for k in 0..255 (FIPS 204 / Montgomery domain). */
static const uint32_t mldsa_zetas[256] = {
    4193792, 25847,   5771523, 7861508, 237124,  7602457, 7504169, 466468,  1826347, 2353451, 8021166, 6288512,
    3119733, 5495562, 3111497, 2680103, 2725464, 1024112, 7300517, 3585928, 7830929, 7260833, 2619752, 6271868,
    6262231, 4520680, 6980856, 5102745, 1757237, 8360995, 4010497, 280005,  2706023, 95776,   3077325, 3530437,
    6718724, 4788269, 5842901, 3915439, 4519302, 5336701, 3574422, 5512770, 3539968, 8079950, 2348700, 7841118,
    6681150, 6736599, 3505694, 4558682, 3507263, 6239768, 6779997, 3699596, 811944,  531354,  954230,  3881043,
    3900724, 5823537, 2071892, 5582638, 4450022, 6851714, 4702672, 5339162, 6927966, 3475950, 2176455, 6795196,
    7122806, 1939314, 4296819, 7380215, 5190273, 5223087, 4747489, 126922,  3412210, 7396998, 2147896, 2715295,
    5412772, 4686924, 7969390, 5903370, 7709315, 7151892, 8357436, 7072248, 7998430, 1349076, 1852771, 6949987,
    5037034, 264944,  508951,  3097992, 44288,   7280319, 904516,  3958618, 4656075, 8371839, 1653064, 5130689,
    2389356, 8169440, 759969,  7063561, 189548,  4827145, 3159746, 6529015, 5971092, 8202977, 1315589, 1341330,
    1285669, 6795489, 7567685, 6940675, 5361315, 4499357, 4751448, 3839961, 2091667, 3407706, 2316500, 3817976,
    5037939, 2244091, 5933984, 4817955, 266997,  2434439, 7144689, 3513181, 4860065, 4621053, 7183191, 5187039,
    900702,  1859098, 909542,  819034,  495491,  6767243, 8337157, 7857917, 7725090, 5257975, 2031748, 3207046,
    4823422, 7855319, 7611795, 4784579, 342297,  286988,  5942594, 4108315, 3437287, 5038140, 1735879, 203044,
    2842341, 2691481, 5790267, 1265009, 4055324, 1247620, 2486353, 1595974, 4613401, 1250494, 2635921, 4832145,
    5386378, 1869119, 1903435, 7329447, 7047359, 1237275, 5062207, 6950192, 7929317, 1312455, 3306115, 6417775,
    7100756, 1917081, 5834105, 7005614, 1500165, 777191,  2235880, 3406031, 7838005, 5548557, 6709241, 6533464,
    5796124, 4656147, 594136,  4603424, 6366809, 2432395, 2454455, 8215696, 1957272, 3369112, 185531,  7173032,
    5196991, 162844,  1616392, 3014001, 810149,  1652634, 4686184, 6581310, 5341501, 3523897, 3866901, 269760,
    2213111, 7404533, 1717735, 472078,  7953734, 1723600, 6577327, 1910376, 6712985, 7276084, 8119771, 4546524,
    5441381, 6144432, 7959518, 6094090, 183443,  7403526, 1612842, 4834730, 7826001, 3919660, 8332111, 7018208,
    3937738, 1400424, 7534263, 1976782,
};

static inline uint32_t field_reduce_once(uint32_t a) {
  uint32_t x = a - MLDSA_Q;
  uint32_t borrow = x >> 31;
  return x + borrow * MLDSA_Q;
}

static inline uint32_t field_add(uint32_t a, uint32_t b) { return field_reduce_once(a + b); }

static inline uint32_t field_sub(uint32_t a, uint32_t b) { return field_reduce_once(a - b + MLDSA_Q); }

static inline uint32_t field_mont_reduce(uint64_t x) {
  uint32_t t = (uint32_t)x * MLDSA_Q_NEG_INV;
  uint32_t u = (uint32_t)((x + (uint64_t)t * MLDSA_Q) >> 32);
  return field_reduce_once(u);
}

static inline uint32_t field_mont_mul(uint32_t a, uint32_t b) { return field_mont_reduce((uint64_t)a * (uint64_t)b); }

static inline uint32_t field_mont_mul_sub(uint32_t a, uint32_t b, uint32_t c) {
  return field_mont_reduce((uint64_t)a * (uint64_t)(b - c + MLDSA_Q));
}

static inline uint32_t field_to_mont_unchecked(uint32_t a) { return field_mont_mul(a, MLDSA_RR); }

static inline uint32_t field_sub_to_mont(uint32_t a, uint32_t b) { return field_mont_mul(a - b + MLDSA_Q, MLDSA_RR); }

static inline uint32_t field_from_mont(uint32_t a) { return field_mont_reduce((uint64_t)a); }

static inline int32_t field_centered_mod(uint32_t r) {
  uint32_t x = field_from_mont(r);
  uint32_t gt = (MLDSA_Q / 2u - x) >> 31;
  return (int32_t)x - (int32_t)(gt * MLDSA_Q);
}

static inline uint32_t field_inf_norm(uint32_t r) {
  uint32_t x = field_from_mont(r);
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

static void poly_add(mldsa_poly *out, const mldsa_poly *a, const mldsa_poly *b) {
  for (size_t i = 0; i < MLDSA_N; i++) out->c[i] = field_add(a->c[i], b->c[i]);
}

static void poly_sub(mldsa_poly *out, const mldsa_poly *a, const mldsa_poly *b) {
  for (size_t i = 0; i < MLDSA_N; i++) out->c[i] = field_sub(a->c[i], b->c[i]);
}

static void ntt_mul(mldsa_poly *out, const mldsa_poly *a, const mldsa_poly *b) {
  for (size_t i = 0; i < MLDSA_N; i++) out->c[i] = field_mont_mul(a->c[i], b->c[i]);
}

static void ntt_mul_acc(mldsa_poly *acc, const mldsa_poly *a, const mldsa_poly *b) {
  for (size_t i = 0; i < MLDSA_N; i++) acc->c[i] = field_add(acc->c[i], field_mont_mul(a->c[i], b->c[i]));
}

static void ntt_forward(mldsa_poly *f) {
  size_t m = 0;
  for (size_t len = 128; len >= 1; len >>= 1) {
    for (size_t start = 0; start < MLDSA_N; start += 2 * len) {
      uint32_t zeta = mldsa_zetas[++m];
      for (size_t j = 0; j < len; j++) {
        uint32_t t = field_mont_mul(zeta, f->c[start + len + j]);
        f->c[start + len + j] = field_sub(f->c[start + j], t);
        f->c[start + j] = field_add(f->c[start + j], t);
      }
    }
  }
}

static void ntt_inverse(mldsa_poly *f) {
  size_t m = 255;
  for (size_t len = 1; len < MLDSA_N; len <<= 1) {
    for (size_t start = 0; start < MLDSA_N; start += 2 * len) {
      uint32_t zeta = mldsa_zetas[m--];
      for (size_t j = 0; j < len; j++) {
        uint32_t t = f->c[start + j];
        f->c[start + j] = field_add(t, f->c[start + len + j]);
        f->c[start + len + j] = field_mont_mul_sub(zeta, f->c[start + len + j], t);
      }
    }
  }
  for (size_t i = 0; i < MLDSA_N; i++) {
    f->c[i] = field_mont_mul(f->c[i], MLDSA_INV_N);
  }
}

static void sample_ntt(mldsa_poly *out, const uint8_t rho[32], uint8_t s, uint8_t r) {
  struct bc_keccak_ctx ctx;
  uint8_t suffix[2] = {s, r};
  bc_keccak_init(&ctx, BC_KECCAK_RATE_SHAKE128, BC_KECCAK_DOMAIN_SHAKE);
  bc_keccak_absorb(&ctx, rho, 32);
  bc_keccak_absorb(&ctx, suffix, 2);

  uint8_t buf[168];
  size_t off = sizeof buf;
  size_t j = 0;
  while (j < MLDSA_N) {
    if (off >= sizeof buf) {
      bc_keccak_squeeze(&ctx, buf, sizeof buf);
      off = 0;
    }
    uint32_t v = ((uint32_t)buf[off] | ((uint32_t)buf[off + 1] << 8) | ((uint32_t)buf[off + 2] << 16)) & 0x7fffffu;
    off += 3;
    if (v < MLDSA_Q) out->c[j++] = field_to_mont_unchecked(v);
  }
  bc_keccak_clear(&ctx);
}

/* RejBoundedPoly for ML-DSA-65 (eta = 4). */
static void sample_bounded_eta4(mldsa_poly *out, const uint8_t rho_prime[64], uint8_t idx) {
  struct bc_keccak_ctx ctx;
  uint8_t suffix[2] = {idx, 0};
  bc_keccak_init(&ctx, BC_KECCAK_RATE_SHAKE256, BC_KECCAK_DOMAIN_SHAKE);
  bc_keccak_absorb(&ctx, rho_prime, 64);
  bc_keccak_absorb(&ctx, suffix, 2);

  uint8_t buf[136];
  size_t off = sizeof buf;
  size_t j = 0;
  while (j < MLDSA_N) {
    if (off >= sizeof buf) {
      bc_keccak_squeeze(&ctx, buf, sizeof buf);
      off = 0;
    }
    uint8_t b = buf[off++];
    uint8_t z0 = b & 0x0fu;
    uint8_t z1 = b >> 4;
    if (z0 <= 8u) out->c[j++] = field_sub_to_mont(4u, z0);
    if (j < MLDSA_N && z1 <= 8u) out->c[j++] = field_sub_to_mont(4u, z1);
  }
  bc_keccak_clear(&ctx);
  bc_volatile_zero(buf, sizeof buf);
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
    out->c[j] = bit == 0 ? MLDSA_ONE : MLDSA_MINUS_ONE;
  }
  bc_volatile_zero(buf, sizeof buf);
  bc_keccak_clear(&ctx);
}

static inline void power2_round(uint32_t r, uint16_t *t1_out, uint32_t *t0_out) {
  uint32_t rr = field_from_mont(r);
  uint32_t r1 = (rr + (1u << 12) - 1u) >> 13;
  *t1_out = (uint16_t)r1;
  *t0_out = field_sub_to_mont(rr, r1 << 13);
}

static inline uint8_t high_bits32(uint32_t x) {
  uint32_t r1 = (x + 127u) >> 7;
  r1 = (r1 * 1025u + (1u << 21)) >> 22;
  return (uint8_t)(r1 & 0x0fu);
}

static inline void decompose32(uint32_t r, uint8_t *r1_out, int32_t *r0_out) {
  uint32_t x = field_from_mont(r);
  uint8_t r1 = high_bits32(x);
  int32_t r0 = (int32_t)x - (int32_t)r1 * (int32_t)(2u * MLDSA_GAMMA2);
  uint32_t gt = (uint32_t)((int32_t)(MLDSA_Q / 2u) - r0) >> 31;
  r0 -= (int32_t)(gt * MLDSA_Q);
  *r1_out = r1;
  *r0_out = r0;
}

static inline uint8_t make_hint32(uint32_t ct0, uint32_t w, uint32_t cs2) {
  uint32_t r_plus_z = field_sub(w, cs2);
  uint8_t v1 = high_bits32(field_from_mont(r_plus_z));
  uint8_t r1 = high_bits32(field_from_mont(field_add(r_plus_z, ct0)));
  uint32_t d = (uint32_t)(v1 ^ r1);
  return (uint8_t)((d | (0u - d)) >> 31);
}

static inline uint8_t use_hint32(uint32_t r, uint8_t hint) {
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

static void w1_encode_absorb(struct bc_keccak_ctx *ctx, const uint8_t w1[MLDSA_N]) {
  uint8_t buf[MLDSA_N / 2];
  for (size_t i = 0; i < MLDSA_N; i += 2) {
    buf[i >> 1] = (uint8_t)(w1[i] | (uint8_t)(w1[i + 1] << 4));
  }
  bc_keccak_absorb(ctx, buf, sizeof buf);
  bc_volatile_zero(buf, sizeof buf);
}

static void bit_pack20(uint8_t out[MLDSA_Z_POLY_BYTES], const mldsa_poly *r) {
  for (size_t i = 0; i < MLDSA_N; i += 2) {
    uint32_t w0 = (uint32_t)((int32_t)MLDSA_GAMMA1 - field_centered_mod(r->c[i]));
    uint32_t w1 = (uint32_t)((int32_t)MLDSA_GAMMA1 - field_centered_mod(r->c[i + 1]));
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
    out->c[i] = field_sub_to_mont(MLDSA_GAMMA1, w0);
    out->c[i + 1] = field_sub_to_mont(MLDSA_GAMMA1, w1);
  }
}

static void pk_encode(uint8_t pk[MLDSA_PK_SIZE], const uint8_t rho[32], const uint16_t t1[MLDSA_K][MLDSA_N]) {
  memcpy(pk, rho, 32);
  uint8_t *p = pk + 32;
  for (size_t r = 0; r < MLDSA_K; r++) {
    for (size_t i = 0; i < MLDSA_N; i += 4) {
      uint16_t c0 = t1[r][i];
      uint16_t c1 = t1[r][i + 1];
      uint16_t c2 = t1[r][i + 2];
      uint16_t c3 = t1[r][i + 3];
      p[0] = (uint8_t)c0;
      p[1] = (uint8_t)((c0 >> 8) | (c1 << 2));
      p[2] = (uint8_t)((c1 >> 6) | (c2 << 4));
      p[3] = (uint8_t)((c2 >> 4) | (c3 << 6));
      p[4] = (uint8_t)(c3 >> 2);
      p += 5;
    }
  }
}

static void pk_decode(const uint8_t pk[MLDSA_PK_SIZE], uint8_t rho[32], uint16_t t1[MLDSA_K][MLDSA_N]) {
  memcpy(rho, pk, 32);
  const uint8_t *p = pk + 32;
  for (size_t r = 0; r < MLDSA_K; r++) {
    for (size_t i = 0; i < MLDSA_N; i += 4) {
      uint8_t b0 = p[0], b1 = p[1], b2 = p[2], b3 = p[3], b4 = p[4];
      t1[r][i] = (uint16_t)(b0 | ((uint16_t)(b1 & 0x03u) << 8));
      t1[r][i + 1] = (uint16_t)((b1 >> 2) | ((uint16_t)(b2 & 0x0fu) << 6));
      t1[r][i + 2] = (uint16_t)((b2 >> 4) | ((uint16_t)(b3 & 0x3fu) << 4));
      t1[r][i + 3] = (uint16_t)((b3 >> 6) | ((uint16_t)b4 << 2));
      p += 5;
    }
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

struct mldsa65_pub_ws {
  mldsa_poly s1[MLDSA_L];
  mldsa_poly a_ij;
  mldsa_poly acc;
  uint16_t t1[MLDSA_K][MLDSA_N];
  uint8_t rho[32];
  uint8_t rho_prime[64];
};

struct mldsa65_ws {
  mldsa_poly a[MLDSA_K * MLDSA_L];
  mldsa_poly s1[MLDSA_L];
  mldsa_poly s2[MLDSA_K];
  mldsa_poly t0[MLDSA_K];
  mldsa_poly y[MLDSA_L];
  mldsa_poly y_hat[MLDSA_L];
  mldsa_poly w[MLDSA_K];
  mldsa_poly z[MLDSA_L];
  mldsa_poly cs2[MLDSA_K];
  mldsa_poly ct0[MLDSA_K];
  mldsa_poly c_hat;
  mldsa_poly tmp;
  mldsa_poly acc;
  uint16_t t1[MLDSA_K][MLDSA_N];
  uint8_t h_bits[MLDSA_K][MLDSA_N];
  uint8_t w1[MLDSA_N];
  uint8_t pk[MLDSA_PK_SIZE];
  uint8_t tr[64];
  uint8_t key_k[32];
  uint8_t rho[32];
  uint8_t rho_prime[64];
  uint8_t y_buf[MLDSA_Z_POLY_BYTES];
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

  for (uint8_t r = 0; r < MLDSA_K; r++) {
    for (uint8_t s = 0; s < MLDSA_L; s++) {
      sample_ntt(&ws->a[r * MLDSA_L + s], ws->rho, s, r);
    }
  }
  for (uint8_t r = 0; r < MLDSA_L; r++) {
    sample_bounded_eta4(&ws->s1[r], ws->rho_prime, r);
    ntt_forward(&ws->s1[r]);
  }
  for (uint8_t r = 0; r < MLDSA_K; r++) {
    sample_bounded_eta4(&ws->s2[r], ws->rho_prime, (uint8_t)(MLDSA_L + r));
    ntt_forward(&ws->s2[r]);
  }

  for (size_t i = 0; i < MLDSA_K; i++) {
    ws->acc = ws->s2[i];
    for (size_t j = 0; j < MLDSA_L; j++) {
      ntt_mul_acc(&ws->acc, &ws->a[i * MLDSA_L + j], &ws->s1[j]);
    }
    ntt_inverse(&ws->acc);
    for (size_t j = 0; j < MLDSA_N; j++) {
      power2_round(ws->acc.c[j], &ws->t1[i][j], &ws->t0[i].c[j]);
    }
    ntt_forward(&ws->t0[i]);
  }

  pk_encode(ws->pk, ws->rho, ws->t1);
  bc_shake256_raw(ws->pk, MLDSA_PK_SIZE, ws->tr, 64);
}

int bc_mldsa65_public(const uint8_t *seed, size_t seed_len, uint8_t *pk, size_t pk_len) {
  if (seed == NULL || pk == NULL || seed_len != MLDSA_SEED_SIZE || pk_len != MLDSA_PK_SIZE) return BC_ERR_INVALID;
  struct mldsa65_pub_ws *ws = (struct mldsa65_pub_ws *)bc_pq_alloc(sizeof *ws, _Alignof(struct mldsa65_pub_ws));
  if (ws == NULL) return BC_ERR_FAILED;

  struct bc_keccak_ctx xi;
  uint8_t dims[2] = {MLDSA_K, MLDSA_L};
  bc_keccak_init(&xi, BC_KECCAK_RATE_SHAKE256, BC_KECCAK_DOMAIN_SHAKE);
  bc_keccak_absorb(&xi, seed, MLDSA_SEED_SIZE);
  bc_keccak_absorb(&xi, dims, 2);
  bc_keccak_squeeze(&xi, ws->rho, 32);
  bc_keccak_squeeze(&xi, ws->rho_prime, 64);
  bc_keccak_clear(&xi);

  for (uint8_t r = 0; r < MLDSA_L; r++) {
    sample_bounded_eta4(&ws->s1[r], ws->rho_prime, r);
    ntt_forward(&ws->s1[r]);
  }
  for (uint8_t i = 0; i < MLDSA_K; i++) {
    sample_bounded_eta4(&ws->acc, ws->rho_prime, (uint8_t)(MLDSA_L + i));
    ntt_forward(&ws->acc);
    for (uint8_t j = 0; j < MLDSA_L; j++) {
      sample_ntt(&ws->a_ij, ws->rho, j, i);
      ntt_mul_acc(&ws->acc, &ws->a_ij, &ws->s1[j]);
    }
    ntt_inverse(&ws->acc);
    for (size_t j = 0; j < MLDSA_N; j++) {
      uint32_t unused_t0 = 0;
      power2_round(ws->acc.c[j], &ws->t1[i][j], &unused_t0);
    }
  }

  pk_encode(pk, ws->rho, ws->t1);
  bc_pq_free(ws, sizeof *ws);
  return BC_OK;
}

int bc_mldsa65_sign(const uint8_t *seed, size_t seed_len, const uint8_t *msg, size_t msg_len, const uint8_t *ctx,
                    size_t ctx_len, const uint8_t *rnd, size_t rnd_len, uint8_t *sig, size_t sig_len) {
  if (seed == NULL || rnd == NULL || sig == NULL || (msg_len != 0 && msg == NULL) || (ctx_len != 0 && ctx == NULL) ||
      seed_len != MLDSA_SEED_SIZE || ctx_len > MLDSA_MAX_CTX_LEN || rnd_len != 32 || sig_len != MLDSA_SIG_SIZE) {
    return BC_ERR_INVALID;
  }
  struct mldsa65_ws *ws = (struct mldsa65_ws *)bc_pq_alloc(sizeof *ws, _Alignof(struct mldsa65_ws));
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

    for (size_t r = 0; r < MLDSA_L; r++) {
      uint8_t ctr[2] = {(uint8_t)(kappa & 0xffu), (uint8_t)(kappa >> 8)};
      kappa++;
      bc_keccak_init(&h, BC_KECCAK_RATE_SHAKE256, BC_KECCAK_DOMAIN_SHAKE);
      bc_keccak_absorb(&h, nonce, sizeof nonce);
      bc_keccak_absorb(&h, ctr, 2);
      bc_keccak_squeeze(&h, ws->y_buf, sizeof ws->y_buf);
      bc_keccak_clear(&h);
      bit_unpack20(&ws->y[r], ws->y_buf);
      ws->y_hat[r] = ws->y[r];
      ntt_forward(&ws->y_hat[r]);
    }

    bc_keccak_init(&h, BC_KECCAK_RATE_SHAKE256, BC_KECCAK_DOMAIN_SHAKE);
    bc_keccak_absorb(&h, mu, sizeof mu);
    for (size_t i = 0; i < MLDSA_K; i++) {
      memset(&ws->acc, 0, sizeof ws->acc);
      for (size_t j = 0; j < MLDSA_L; j++) {
        ntt_mul_acc(&ws->acc, &ws->a[i * MLDSA_L + j], &ws->y_hat[j]);
      }
      ntt_inverse(&ws->acc);
      ws->w[i] = ws->acc;
      for (size_t j = 0; j < MLDSA_N; j++) ws->w1[j] = high_bits32(field_from_mont(ws->w[i].c[j]));
      w1_encode_absorb(&h, ws->w1);
    }
    bc_keccak_squeeze(&h, ch, sizeof ch);
    bc_keccak_clear(&h);

    sample_in_ball(&ws->c_hat, ch);
    ntt_forward(&ws->c_hat);

    int rejected = 0;
    for (size_t i = 0; i < MLDSA_L; i++) {
      ntt_mul(&ws->tmp, &ws->c_hat, &ws->s1[i]);
      ntt_inverse(&ws->tmp);
      poly_add(&ws->z[i], &ws->y[i], &ws->tmp);
      rejected |= poly_exceeds_bound(&ws->z[i], gamma1_minus_beta);
    }
    if (rejected) continue;

    for (size_t i = 0; i < MLDSA_K; i++) {
      ntt_mul(&ws->cs2[i], &ws->c_hat, &ws->s2[i]);
      ntt_inverse(&ws->cs2[i]);
      poly_sub(&ws->tmp, &ws->w[i], &ws->cs2[i]);
      rejected |= low_bits_exceed_bound(&ws->tmp, gamma2_minus_beta);
    }
    if (rejected) continue;

    for (size_t i = 0; i < MLDSA_K; i++) {
      ntt_mul(&ws->ct0[i], &ws->c_hat, &ws->t0[i]);
      ntt_inverse(&ws->ct0[i]);
      rejected |= poly_exceeds_bound(&ws->ct0[i], MLDSA_GAMMA2);
    }
    if (rejected) continue;

    unsigned hint_count = 0;
    for (size_t i = 0; i < MLDSA_K; i++) {
      for (size_t j = 0; j < MLDSA_N; j++) {
        uint8_t hb = make_hint32(ws->ct0[i].c[j], ws->w[i].c[j], ws->cs2[i].c[j]);
        ws->h_bits[i][j] = hb;
        hint_count += hb;
      }
    }
    if (hint_count > MLDSA_OMEGA) continue;

    /* Encode signature: ch[48] || z[5 * 640] || hint[55 + 6]. */
    memcpy(sig, ch, MLDSA_CH_SIZE);
    uint8_t *p = sig + MLDSA_CH_SIZE;
    for (size_t i = 0; i < MLDSA_L; i++) {
      bit_pack20(p, &ws->z[i]);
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

  bc_volatile_zero(mu, sizeof mu);
  bc_volatile_zero(nonce, sizeof nonce);
  bc_pq_free(ws, sizeof *ws);
  return BC_OK;
}

struct mldsa65_verify_ws {
  mldsa_poly z[MLDSA_L];
  mldsa_poly c_hat;
  mldsa_poly a_ij;
  mldsa_poly t1_hat;
  mldsa_poly acc;
  mldsa_poly tmp;
  uint16_t t1[MLDSA_K][MLDSA_N];
  uint8_t h_bits[MLDSA_K][MLDSA_N];
  uint8_t w1[MLDSA_N];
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
      (struct mldsa65_verify_ws *)bc_pq_alloc(sizeof *ws, _Alignof(struct mldsa65_verify_ws));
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

  pk_decode(pk, ws->rho, ws->t1);
  bc_shake256_raw(pk, MLDSA_PK_SIZE, ws->tr, 64);
  compute_mu(ws->tr, msg, msg_len, ctx, ctx_len, ws->mu);

  sample_in_ball(&ws->c_hat, ch);
  ntt_forward(&ws->c_hat);

  struct bc_keccak_ctx h;
  bc_keccak_init(&h, BC_KECCAK_RATE_SHAKE256, BC_KECCAK_DOMAIN_SHAKE);
  bc_keccak_absorb(&h, ws->mu, sizeof ws->mu);

  for (uint8_t i = 0; i < MLDSA_K; i++) {
    memset(&ws->acc, 0, sizeof ws->acc);
    for (uint8_t j = 0; j < MLDSA_L; j++) {
      sample_ntt(&ws->a_ij, ws->rho, j, i);
      ntt_mul_acc(&ws->acc, &ws->a_ij, &ws->z[j]);
    }
    for (size_t j = 0; j < MLDSA_N; j++) {
      ws->t1_hat.c[j] = field_to_mont_unchecked((uint32_t)ws->t1[i][j] << 13);
    }
    ntt_forward(&ws->t1_hat);
    ntt_mul(&ws->tmp, &ws->c_hat, &ws->t1_hat);
    poly_sub(&ws->acc, &ws->acc, &ws->tmp);
    ntt_inverse(&ws->acc);

    for (size_t j = 0; j < MLDSA_N; j++) {
      ws->w1[j] = use_hint32(ws->acc.c[j], ws->h_bits[i][j]);
    }
    w1_encode_absorb(&h, ws->w1);
  }

  uint8_t computed_ch[MLDSA_CH_SIZE];
  bc_keccak_squeeze(&h, computed_ch, sizeof computed_ch);
  bc_keccak_clear(&h);

  uint8_t diff = 0;
  for (size_t i = 0; i < MLDSA_CH_SIZE; i++) diff |= (uint8_t)(ch[i] ^ computed_ch[i]);
  bc_pq_free(ws, sizeof *ws);
  return diff == 0 ? BC_OK : BC_ERR_REFUSED;
}
