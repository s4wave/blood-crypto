/* TLS 1.3 over memory buffers and self-signed Ed25519 and ECDSA P-256 X.509 certificates.
 *
 * TLS priority:
 *   1. rustls (rustls-ffi)
 *   2. BoringSSL
 *   3. OpenSSL 3 / 4
 */
#ifndef __wasm__
#include "api.h"

#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

/* Constants from openssl/ssl.h, openssl/tls1.h, openssl/asn1.h and openssl/obj_mac.h. */
enum {
  CTRL_SET_HOSTNAME = 55,
  CTRL_CHAIN_CERT = 89,
  CTRL_SET_MIN_PROTO = 123,
  CTRL_SET_MAX_PROTO = 124,
  TLS1_3 = 0x0304,
  VERIFY_PEER = 1,
  ERROR_WANT_READ = 2,
  ERROR_ZERO_RETURN = 6,
  MBSTRING_UTF8 = 0x1000,
  NID_SUBJECT_ALT_NAME = 85,
  NID_BASIC_CONSTRAINTS = 87,
  PKEY_ED25519 = 1087,
  MAX_NAME = 253,
  RUSTLS_RESULT_OK = 7000,
  RUSTLS_RESULT_PLAINTEXT_EMPTY = 7004
};

struct bc_tls_ctx {
  uint32_t backend;
  int is_server;
  const struct bc_evp_api *evp;
  void *inner;
};

struct bc_tls_conn {
  uint32_t backend;
  const struct bc_evp_api *evp;
  void *inner;
  /* Memory queues used when backend == BC_BACKEND_RUSTLS. */
  uint8_t *rx_buf;
  size_t rx_len;
  size_t rx_cap;
  uint8_t *tx_buf;
  size_t tx_len;
  size_t tx_cap;
};

int bc_refuse_password(char *buffer, int size, int writing, void *data) {
  (void)buffer, (void)size, (void)writing, (void)data;
  return -1;
}

static int copy_name(const uint8_t *name, size_t len, char *out) {
  if (len == 0 || len > MAX_NAME) return 0;
  for (size_t i = 0; i < len; i++) {
    uint8_t c = name[i];
    int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.';
    if (!ok) return 0;
    out[i] = (char)c;
  }
  out[len] = 0;
  return 1;
}

/* -------------------------------------------------------------------------
 * rustls-ffi memory queue helpers
 * ------------------------------------------------------------------------- */
static int buf_append(uint8_t **buf, size_t *len, size_t *cap, const uint8_t *data, size_t n) {
  if (n == 0) return 1;
  if (*len + n > *cap) {
    size_t next = *cap == 0 ? 4096 : *cap;
    while (next < *len + n) next *= 2;
    uint8_t *p = realloc(*buf, next);
    if (p == NULL) return 0;
    *buf = p;
    *cap = next;
  }
  memcpy(*buf + *len, data, n);
  *len += n;
  return 1;
}

static rustls_io_result rustls_read_cb(void *userdata, uint8_t *buf, size_t n, size_t *out_n) {
  struct bc_tls_conn *c = (struct bc_tls_conn *)userdata;
  if (c->rx_len == 0) {
    *out_n = 0;
    return EAGAIN;
  }
  size_t take = c->rx_len < n ? c->rx_len : n;
  memcpy(buf, c->rx_buf, take);
  memmove(c->rx_buf, c->rx_buf + take, c->rx_len - take);
  c->rx_len -= take;
  *out_n = take;
  return 0;
}

static rustls_io_result rustls_write_cb(void *userdata, const uint8_t *buf, size_t n, size_t *out_n) {
  struct bc_tls_conn *c = (struct bc_tls_conn *)userdata;
  if (!buf_append(&c->tx_buf, &c->tx_len, &c->tx_cap, buf, n)) {
    *out_n = 0;
    return ENOMEM;
  }
  *out_n = n;
  return 0;
}

static void rustls_pump_tx(struct bc_tls_conn *c) {
  const struct bc_rustls_api *r = bc_rustls();
  rustls_connection *rc = (rustls_connection *)c->inner;
  while (r->rustls_connection_wants_write(rc)) {
    size_t wrote = 0;
    if (r->rustls_connection_write_tls(rc, rustls_write_cb, c, &wrote) != 0 || wrote == 0) break;
  }
}

/* -------------------------------------------------------------------------
 * BoringSSL / OpenSSL helpers
 * ------------------------------------------------------------------------- */
static SSL_CTX *evp_new_context(const struct bc_evp_api *e, const SSL_METHOD *method) {
  static const uint16_t boring_verify_prefs[] = {
      0x0807, /* SSL_SIGN_ED25519 */
      0x0403, /* SSL_SIGN_ECDSA_SECP256R1_SHA256 */
      0x0503, /* SSL_SIGN_ECDSA_SECP384R1_SHA384 */
      0x0804, /* SSL_SIGN_RSA_PSS_RSAE_SHA256 */
      0x0805, /* SSL_SIGN_RSA_PSS_RSAE_SHA384 */
      0x0806, /* SSL_SIGN_RSA_PSS_RSAE_SHA512 */
  };
  SSL_CTX *ctx = e->SSL_CTX_new(method);
  if (ctx == NULL) return NULL;
  int ok = e->is_boringssl ? (e->SSL_CTX_set_min_proto_version(ctx, TLS1_3) == 1 &&
                              e->SSL_CTX_set_max_proto_version(ctx, TLS1_3) == 1 &&
                              e->SSL_CTX_set_verify_algorithm_prefs(ctx, boring_verify_prefs,
                                                                    sizeof boring_verify_prefs / sizeof boring_verify_prefs[0]) == 1)
                           : (e->SSL_CTX_ctrl(ctx, CTRL_SET_MIN_PROTO, TLS1_3, NULL) == 1 &&
                              e->SSL_CTX_ctrl(ctx, CTRL_SET_MAX_PROTO, TLS1_3, NULL) == 1);
  if (ok) return ctx;
  e->SSL_CTX_free(ctx);
  return NULL;
}

static int evp_outcome(const struct bc_evp_api *e, SSL *ssl, int result) {
  if (result > 0) return BC_OK;
  int error = e->SSL_get_error(ssl, result);
  e->ERR_clear_error();
  return error == ERROR_WANT_READ ? BC_WANT_INPUT : error == ERROR_ZERO_RETURN ? BC_CLOSED : BC_ERR_REFUSED;
}

/* -------------------------------------------------------------------------
 * Public TLS FFI
 * ------------------------------------------------------------------------- */
struct bc_tls_ctx *bc_tls_client_new(const uint8_t *roots, size_t roots_len) {
  if (roots == NULL || roots_len == 0 || roots_len > INT_MAX) return NULL;

  /* Priority 1: rustls-ffi. */
  const struct bc_rustls_api *r = bc_rustls();
  if (r != NULL) {
    uint16_t tls13 = TLS1_3;
    rustls_root_cert_store_builder *sb = r->rustls_root_cert_store_builder_new();
    const rustls_root_cert_store *store = NULL;
    rustls_web_pki_server_cert_verifier_builder *vb = NULL;
    rustls_server_cert_verifier *verifier = NULL;
    rustls_client_config_builder *cb = NULL;
    const rustls_client_config *cfg = NULL;

    int ok = sb != NULL && r->rustls_root_cert_store_builder_add_pem(sb, roots, roots_len, 1) == RUSTLS_RESULT_OK &&
             r->rustls_root_cert_store_builder_build(sb, &store) == RUSTLS_RESULT_OK && store != NULL;
    if (sb != NULL) r->rustls_root_cert_store_builder_free(sb);
    if (ok) {
      vb = r->rustls_web_pki_server_cert_verifier_builder_new(store);
      ok = vb != NULL && r->rustls_web_pki_server_cert_verifier_builder_build(vb, &verifier) == RUSTLS_RESULT_OK &&
           verifier != NULL;
      if (vb != NULL) r->rustls_web_pki_server_cert_verifier_builder_free(vb);
    }
    if (store != NULL) r->rustls_root_cert_store_free(store);
    if (ok) {
      ok = r->rustls_client_config_builder_new_custom(NULL, 0, &tls13, 1, &cb) == RUSTLS_RESULT_OK && cb != NULL;
      if (ok) {
        r->rustls_client_config_builder_set_server_verifier(cb, verifier);
        cfg = r->rustls_client_config_builder_build(cb);
        ok = cfg != NULL;
      }
      if (!ok && cb != NULL) r->rustls_client_config_builder_free(cb);
    }
    if (verifier != NULL) r->rustls_server_cert_verifier_free(verifier);
    if (ok) {
      struct bc_tls_ctx *ctx = calloc(1, sizeof *ctx);
      if (ctx != NULL) {
        ctx->backend = BC_BACKEND_RUSTLS;
        ctx->is_server = 0;
        ctx->inner = (void *)cfg;
        return ctx;
      }
      r->rustls_client_config_free(cfg);
    }
    return NULL;
  }

  /* Priority 2/3: BoringSSL -> OpenSSL. */
  const struct bc_evp_api *e = bc_evp_ssl_any();
  if (e == NULL) return NULL;
  e->ERR_clear_error();
  SSL_CTX *ssl_ctx = evp_new_context(e, e->TLS_client_method());
  BIO *in = e->BIO_new_mem_buf(roots, (int)roots_len);
  int count = 0, ok = ssl_ctx != NULL && in != NULL;
  for (X509 *cert; ok && (cert = e->PEM_read_bio_X509(in, NULL, bc_refuse_password, NULL)) != NULL; count++) {
    ok = e->X509_STORE_add_cert(e->SSL_CTX_get_cert_store(ssl_ctx), cert) == 1;
    e->X509_free(cert);
  }
  e->BIO_free(in);
  e->ERR_clear_error();
  if (!ok || count == 0) {
    e->SSL_CTX_free(ssl_ctx);
    return NULL;
  }
  e->SSL_CTX_set_verify(ssl_ctx, VERIFY_PEER, NULL);
  struct bc_tls_ctx *ctx = calloc(1, sizeof *ctx);
  if (ctx == NULL) {
    e->SSL_CTX_free(ssl_ctx);
    return NULL;
  }
  ctx->backend = e->is_boringssl ? BC_BACKEND_BORINGSSL : BC_BACKEND_OPENSSL;
  ctx->is_server = 0;
  ctx->evp = e;
  ctx->inner = ssl_ctx;
  return ctx;
}

struct bc_tls_ctx *bc_tls_server_new(const uint8_t *chain, size_t chain_len, const uint8_t *key, size_t key_len) {
  if (chain == NULL || key == NULL || chain_len == 0 || chain_len > INT_MAX || key_len == 0 || key_len > INT_MAX) return NULL;

  /* Priority 1: rustls-ffi. */
  const struct bc_rustls_api *r = bc_rustls();
  if (r != NULL) {
    uint16_t tls13 = TLS1_3;
    const rustls_certified_key *ckey = NULL;
    rustls_server_config_builder *sb = NULL;
    const rustls_server_config *cfg = NULL;
    int ok = r->rustls_certified_key_build(chain, chain_len, key, key_len, &ckey) == RUSTLS_RESULT_OK && ckey != NULL &&
             r->rustls_server_config_builder_new_custom(NULL, 0, &tls13, 1, &sb) == RUSTLS_RESULT_OK && sb != NULL &&
             r->rustls_server_config_builder_set_certified_keys(sb, &ckey, 1) == RUSTLS_RESULT_OK;
    if (ok) {
      cfg = r->rustls_server_config_builder_build(sb);
      ok = cfg != NULL;
    } else if (sb != NULL) {
      r->rustls_server_config_builder_free(sb);
    }
    if (ckey != NULL) r->rustls_certified_key_free(ckey);
    if (ok) {
      struct bc_tls_ctx *ctx = calloc(1, sizeof *ctx);
      if (ctx != NULL) {
        ctx->backend = BC_BACKEND_RUSTLS;
        ctx->is_server = 1;
        ctx->inner = (void *)cfg;
        return ctx;
      }
      r->rustls_server_config_free(cfg);
    }
    return NULL;
  }

  /* Priority 2/3: BoringSSL -> OpenSSL. */
  const struct bc_evp_api *e = bc_evp_ssl_any();
  if (e == NULL) return NULL;
  e->ERR_clear_error();
  SSL_CTX *ssl_ctx = evp_new_context(e, e->TLS_server_method());
  BIO *chain_in = e->BIO_new_mem_buf(chain, (int)chain_len);
  BIO *key_in = e->BIO_new_mem_buf(key, (int)key_len);
  EVP_PKEY *pkey = key_in == NULL ? NULL : e->PEM_read_bio_PrivateKey(key_in, NULL, bc_refuse_password, NULL);
  int count = 0, ok = ssl_ctx != NULL && chain_in != NULL && pkey != NULL;
  for (X509 *cert; ok && (cert = e->PEM_read_bio_X509(chain_in, NULL, bc_refuse_password, NULL)) != NULL; count++) {
    if (count == 0) {
      ok = e->SSL_CTX_use_certificate(ssl_ctx, cert) == 1;
      e->X509_free(cert);
    } else if (e->is_boringssl) {
      /* SSL_CTX_add_extra_chain_cert takes ownership on success. */
      ok = e->SSL_CTX_add_extra_chain_cert(ssl_ctx, cert) == 1;
      if (!ok) e->X509_free(cert);
    } else {
      ok = e->SSL_CTX_ctrl(ssl_ctx, CTRL_CHAIN_CERT, 1, cert) == 1;
      e->X509_free(cert);
    }
  }
  ok = ok && count > 0 && e->SSL_CTX_use_PrivateKey(ssl_ctx, pkey) == 1 && e->SSL_CTX_check_private_key(ssl_ctx) == 1;
  e->EVP_PKEY_free(pkey);
  e->BIO_free(key_in);
  e->BIO_free(chain_in);
  e->ERR_clear_error();
  if (!ok) {
    e->SSL_CTX_free(ssl_ctx);
    return NULL;
  }
  struct bc_tls_ctx *ctx = calloc(1, sizeof *ctx);
  if (ctx == NULL) {
    e->SSL_CTX_free(ssl_ctx);
    return NULL;
  }
  ctx->backend = e->is_boringssl ? BC_BACKEND_BORINGSSL : BC_BACKEND_OPENSSL;
  ctx->is_server = 1;
  ctx->evp = e;
  ctx->inner = ssl_ctx;
  return ctx;
}

void bc_tls_context_free(struct bc_tls_ctx *ctx) {
  if (ctx == NULL) return;
  if (ctx->backend == BC_BACKEND_RUSTLS) {
    const struct bc_rustls_api *r = bc_rustls();
    if (ctx->is_server) r->rustls_server_config_free((const rustls_server_config *)ctx->inner);
    else r->rustls_client_config_free((const rustls_client_config *)ctx->inner);
  } else {
    ctx->evp->SSL_CTX_free((SSL_CTX *)ctx->inner);
  }
  free(ctx);
}

struct bc_tls_conn *bc_tls_connection_new(struct bc_tls_ctx *ctx, const uint8_t *name, size_t name_len) {
  if (ctx == NULL || (name_len != 0 && name == NULL)) return NULL;
  char host[MAX_NAME + 1];
  if (name_len != 0 && !copy_name(name, name_len, host)) return NULL;

  if (ctx->backend == BC_BACKEND_RUSTLS) {
    const struct bc_rustls_api *r = bc_rustls();
    rustls_connection *rc = NULL;
    rustls_result res = name_len == 0 ? r->rustls_server_connection_new((const rustls_server_config *)ctx->inner, &rc)
                                      : r->rustls_client_connection_new((const rustls_client_config *)ctx->inner, host, &rc);
    if (res != RUSTLS_RESULT_OK || rc == NULL) return NULL;
    struct bc_tls_conn *conn = calloc(1, sizeof *conn);
    if (conn == NULL) {
      r->rustls_connection_free(rc);
      return NULL;
    }
    conn->backend = BC_BACKEND_RUSTLS;
    conn->inner = rc;
    return conn;
  }

  const struct bc_evp_api *e = ctx->evp;
  e->ERR_clear_error();
  SSL *ssl = e->SSL_new((SSL_CTX *)ctx->inner);
  BIO *in = e->BIO_new(e->BIO_s_mem()), *out = e->BIO_new(e->BIO_s_mem());
  if (ssl == NULL || in == NULL || out == NULL) {
    e->BIO_free(in);
    e->BIO_free(out);
    e->SSL_free(ssl);
    return NULL;
  }
  e->SSL_set_bio(ssl, in, out);
  if (name_len == 0) {
    e->SSL_set_accept_state(ssl);
  } else {
    e->SSL_set_connect_state(ssl);
    int sni_ok = e->is_boringssl ? e->SSL_set_tlsext_host_name(ssl, host) == 1
                                 : e->SSL_ctrl(ssl, CTRL_SET_HOSTNAME, 0, host) == 1;
    if (e->SSL_set1_host(ssl, host) != 1 || !sni_ok) {
      e->SSL_free(ssl);
      return NULL;
    }
  }
  struct bc_tls_conn *conn = calloc(1, sizeof *conn);
  if (conn == NULL) {
    e->SSL_free(ssl);
    return NULL;
  }
  conn->backend = ctx->backend;
  conn->evp = e;
  conn->inner = ssl;
  return conn;
}

void bc_tls_connection_free(struct bc_tls_conn *conn) {
  if (conn == NULL) return;
  if (conn->backend == BC_BACKEND_RUSTLS) {
    bc_rustls()->rustls_connection_free((rustls_connection *)conn->inner);
    free(conn->rx_buf);
    free(conn->tx_buf);
  } else {
    conn->evp->SSL_free((SSL *)conn->inner);
  }
  free(conn);
}

int bc_tls_handshake(struct bc_tls_conn *conn) {
  if (conn == NULL) return BC_ERR_INVALID;
  if (conn->backend == BC_BACKEND_RUSTLS) {
    const struct bc_rustls_api *r = bc_rustls();
    rustls_connection *rc = (rustls_connection *)conn->inner;
    while (r->rustls_connection_wants_read(rc) && conn->rx_len > 0) {
      size_t got = 0;
      int io = r->rustls_connection_read_tls(rc, rustls_read_cb, conn, &got);
      if (io != 0 || got == 0) break;
      rustls_result pr = r->rustls_connection_process_new_packets(rc);
      if (pr != RUSTLS_RESULT_OK) {
        rustls_pump_tx(conn);
        return BC_ERR_REFUSED;
      }
    }
    rustls_pump_tx(conn);
    return r->rustls_connection_is_handshaking(rc) ? BC_WANT_INPUT : BC_OK;
  }
  const struct bc_evp_api *e = conn->evp;
  e->ERR_clear_error();
  return evp_outcome(e, (SSL *)conn->inner, e->SSL_do_handshake((SSL *)conn->inner));
}

int bc_tls_version(struct bc_tls_conn *conn) {
  if (conn == NULL) return 0;
  if (conn->backend == BC_BACKEND_RUSTLS) {
    return (int)bc_rustls()->rustls_connection_get_protocol_version((const rustls_connection *)conn->inner);
  }
  return conn->evp->SSL_version((const SSL *)conn->inner);
}

int bc_tls_feed(struct bc_tls_conn *conn, const uint8_t *data, size_t len) {
  if (conn == NULL || (len != 0 && data == NULL) || len > INT_MAX) return BC_ERR_INVALID;
  if (len == 0) return BC_OK;
  if (conn->backend == BC_BACKEND_RUSTLS) {
    return buf_append(&conn->rx_buf, &conn->rx_len, &conn->rx_cap, data, len) ? BC_OK : BC_ERR_FAILED;
  }
  const struct bc_evp_api *e = conn->evp;
  return e->BIO_write(e->SSL_get_rbio((const SSL *)conn->inner), data, (int)len) == (int)len ? BC_OK : BC_ERR_FAILED;
}

uint64_t bc_tls_pending(struct bc_tls_conn *conn) {
  if (conn == NULL) return 0;
  if (conn->backend == BC_BACKEND_RUSTLS) {
    rustls_pump_tx(conn);
    return (uint64_t)conn->tx_len;
  }
  const struct bc_evp_api *e = conn->evp;
  return (uint64_t)e->BIO_ctrl_pending(e->SSL_get_wbio((const SSL *)conn->inner));
}

int bc_tls_drain(struct bc_tls_conn *conn, uint8_t *out, size_t out_len) {
  if (conn == NULL || (out_len != 0 && out == NULL) || out_len > INT_MAX) return BC_ERR_INVALID;
  if (out_len == 0) return BC_OK;
  if (conn->backend == BC_BACKEND_RUSTLS) {
    rustls_pump_tx(conn);
    if (out_len > conn->tx_len) return BC_ERR_FAILED;
    memcpy(out, conn->tx_buf, out_len);
    memmove(conn->tx_buf, conn->tx_buf + out_len, conn->tx_len - out_len);
    conn->tx_len -= out_len;
    return BC_OK;
  }
  const struct bc_evp_api *e = conn->evp;
  return e->BIO_read(e->SSL_get_wbio((const SSL *)conn->inner), out, (int)out_len) == (int)out_len ? BC_OK : BC_ERR_FAILED;
}

int bc_tls_write(struct bc_tls_conn *conn, const uint8_t *data, size_t len) {
  if (conn == NULL || (len != 0 && data == NULL) || len > INT_MAX) return BC_ERR_INVALID;
  if (len == 0) return BC_OK;
  if (conn->backend == BC_BACKEND_RUSTLS) {
    const struct bc_rustls_api *r = bc_rustls();
    rustls_connection *rc = (rustls_connection *)conn->inner;
    size_t pos = 0;
    while (pos < len) {
      size_t wrote = 0;
      rustls_result res = r->rustls_connection_write(rc, data + pos, len - pos, &wrote);
      if (res != RUSTLS_RESULT_OK) return BC_ERR_REFUSED;
      rustls_pump_tx(conn);
      if (wrote == 0) return BC_ERR_FAILED;
      pos += wrote;
    }
    return BC_OK;
  }
  const struct bc_evp_api *e = conn->evp;
  e->ERR_clear_error();
  int n = e->SSL_write((SSL *)conn->inner, data, (int)len);
  if (n > 0) return (size_t)n == len ? BC_OK : BC_ERR_FAILED;
  return evp_outcome(e, (SSL *)conn->inner, n);
}

int bc_tls_read(struct bc_tls_conn *conn, uint8_t *out, size_t out_len, size_t *read) {
  if (read != NULL) *read = 0;
  if (conn == NULL || read == NULL || (out_len != 0 && out == NULL) || out_len > INT_MAX) return BC_ERR_INVALID;
  if (conn->backend == BC_BACKEND_RUSTLS) {
    const struct bc_rustls_api *r = bc_rustls();
    rustls_connection *rc = (rustls_connection *)conn->inner;
    while (r->rustls_connection_wants_read(rc) && conn->rx_len > 0) {
      size_t got = 0;
      int io = r->rustls_connection_read_tls(rc, rustls_read_cb, conn, &got);
      if (io != 0 || got == 0) break;
      rustls_result pr = r->rustls_connection_process_new_packets(rc);
      if (pr != RUSTLS_RESULT_OK) return BC_ERR_REFUSED;
    }
    size_t n = 0;
    rustls_result res = r->rustls_connection_read(rc, out, out_len, &n);
    if (res == RUSTLS_RESULT_PLAINTEXT_EMPTY) return BC_WANT_INPUT;
    if (res != RUSTLS_RESULT_OK) return BC_ERR_REFUSED;
    if (n == 0) return BC_CLOSED;
    *read = n;
    return BC_OK;
  }
  const struct bc_evp_api *e = conn->evp;
  e->ERR_clear_error();
  int n = e->SSL_read((SSL *)conn->inner, out, (int)out_len);
  if (n > 0) {
    *read = (size_t)n;
    return BC_OK;
  }
  return evp_outcome(e, (SSL *)conn->inner, n);
}

int bc_tls_shutdown(struct bc_tls_conn *conn) {
  if (conn == NULL) return BC_ERR_INVALID;
  if (conn->backend == BC_BACKEND_RUSTLS) {
    bc_rustls()->rustls_connection_send_close_notify((rustls_connection *)conn->inner);
    rustls_pump_tx(conn);
    return BC_OK;
  }
  const struct bc_evp_api *e = conn->evp;
  e->ERR_clear_error();
  int result = e->SSL_shutdown((SSL *)conn->inner);
  e->ERR_clear_error();
  return result >= 0 ? BC_OK : BC_ERR_FAILED;
}

/* -------------------------------------------------------------------------
 * Self-signed X.509 certificate generation: Ed25519 (BoringSSL / OpenSSL), ECDSA P-256 (OpenSSL)
 * ------------------------------------------------------------------------- */
static int add_extension(const struct bc_evp_api *e, X509 *cert, int nid, const char *value) {
  X509_EXTENSION *extension = e->X509V3_EXT_nconf_nid(NULL, NULL, nid, value);
  int ok = extension != NULL && e->X509_add_ext(cert, extension, -1) == 1;
  e->X509_EXTENSION_free(extension);
  return ok;
}

/* fill_identity sets every field of a self-issued version 3 certificate except its extensions and signature. */
static int fill_identity(const struct bc_evp_api *e, X509 *cert, EVP_PKEY *pkey, const char *common_name, uint32_t days) {
  uint64_t serial = 0;
  if (e->RAND_bytes((unsigned char *)&serial, sizeof serial) != 1) return 0;
  serial = (serial >> 1) | 1;

  X509_NAME *subject = e->X509_get_subject_name(cert);
  return e->X509_set_version(cert, 2) == 1 && e->ASN1_INTEGER_set_uint64(e->X509_get_serialNumber(cert), serial) == 1 &&
         e->X509_gmtime_adj(e->X509_getm_notBefore(cert), -3600) != NULL &&
         e->X509_gmtime_adj(e->X509_getm_notAfter(cert), (long)days * 86400) != NULL && e->X509_set_pubkey(cert, pkey) == 1 &&
         e->X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_UTF8, (const unsigned char *)common_name,
                                       (int)strlen(common_name), -1, 0) == 1 &&
         e->X509_set_issuer_name(cert, subject) == 1;
}

static int fill_certificate(const struct bc_evp_api *e, X509 *cert, EVP_PKEY *pkey, const char *host, uint32_t days) {
  char alternative[MAX_NAME + 5] = "DNS:";
  memcpy(alternative + 4, host, strlen(host) + 1);
  return fill_identity(e, cert, pkey, "blood-crypto", days) &&
         add_extension(e, cert, NID_BASIC_CONSTRAINTS, "critical,CA:TRUE") &&
         add_extension(e, cert, NID_SUBJECT_ALT_NAME, alternative) && e->X509_sign(cert, pkey, NULL) > 0;
}

static int bio_take(const struct bc_evp_api *e, BIO *bio, uint8_t *out, size_t out_len, size_t *written) {
  size_t size = e->BIO_ctrl_pending(bio);
  if (size == 0 || size > out_len || size > INT_MAX || e->BIO_read(bio, out, (int)size) != (int)size) return 0;
  *written = size;
  return 1;
}

static int write_pem_pair(const struct bc_evp_api *e, X509 *cert, EVP_PKEY *pkey, uint8_t *cert_out, size_t cert_out_len,
                          size_t *cert_written, uint8_t *key_out, size_t key_out_len, size_t *key_written) {
  BIO *cert_bio = e->BIO_new(e->BIO_s_mem()), *key_bio = e->BIO_new(e->BIO_s_mem());
  int ok = cert_bio != NULL && key_bio != NULL && e->PEM_write_bio_X509(cert_bio, cert) == 1 &&
           e->PEM_write_bio_PKCS8PrivateKey(key_bio, pkey, NULL, NULL, 0, NULL, NULL) == 1 &&
           bio_take(e, cert_bio, cert_out, cert_out_len, cert_written) &&
           bio_take(e, key_bio, key_out, key_out_len, key_written);
  e->BIO_free(key_bio);
  e->BIO_free(cert_bio);
  return ok;
}

int bc_tls_self_signed(const uint8_t *seed, size_t seed_len, const uint8_t *name, size_t name_len, uint32_t days,
                       uint8_t *cert_out, size_t cert_out_len, size_t *cert_written, uint8_t *key_out, size_t key_out_len,
                       size_t *key_written) {
  if (cert_written != NULL) *cert_written = 0;
  if (key_written != NULL) *key_written = 0;
  const struct bc_evp_api *e = bc_evp_any();
  char host[MAX_NAME + 1];
  if (e == NULL) return BC_ERR_UNAVAILABLE;
  if (seed == NULL || name == NULL || cert_out == NULL || cert_written == NULL || key_out == NULL || key_written == NULL ||
      seed_len != 32 || days == 0 || days > 3650 || !copy_name(name, name_len, host))
    return BC_ERR_INVALID;

  e->ERR_clear_error();
  EVP_PKEY *pkey = e->EVP_PKEY_new_raw_private_key(bc_nid_ed25519(e), NULL, seed, seed_len);
  X509 *cert = e->X509_new();
  int ok = pkey != NULL && cert != NULL && fill_certificate(e, cert, pkey, host, days) &&
           write_pem_pair(e, cert, pkey, cert_out, cert_out_len, cert_written, key_out, key_out_len, key_written);
  e->X509_free(cert);
  e->EVP_PKEY_free(pkey);
  e->ERR_clear_error();
  return ok ? BC_OK : BC_ERR_FAILED;
}

/* A WebRTC peer checks the certificate's fingerprint instead of its name, so this certificate has no extensions. */
int bc_ecdsa_self_signed(uint32_t days, uint8_t *cert_out, size_t cert_out_len, size_t *cert_written, uint8_t *key_out,
                         size_t key_out_len, size_t *key_written) {
  if (cert_written != NULL) *cert_written = 0;
  if (key_written != NULL) *key_written = 0;
  const struct bc_evp_api *o = bc_openssl();
  if (o == NULL) return BC_ERR_UNAVAILABLE;
  if (cert_out == NULL || cert_written == NULL || key_out == NULL || key_written == NULL || days == 0 || days > 3650)
    return BC_ERR_INVALID;

  o->ERR_clear_error();
  EVP_PKEY *pkey = o->EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
  X509 *cert = o->X509_new();
  int ok = pkey != NULL && cert != NULL && fill_identity(o, cert, pkey, "WebRTC", days) &&
           o->X509_sign(cert, pkey, o->EVP_sha256()) > 0 &&
           write_pem_pair(o, cert, pkey, cert_out, cert_out_len, cert_written, key_out, key_out_len, key_written);
  o->X509_free(cert);
  o->EVP_PKEY_free(pkey);
  o->ERR_clear_error();
  return ok ? BC_OK : BC_ERR_FAILED;
}

int bc_certificate_der(const uint8_t *pem, size_t pem_len, uint8_t *out, size_t out_len, size_t *written) {
  if (written != NULL) *written = 0;
  const struct bc_evp_api *o = bc_openssl();
  if (o == NULL) return BC_ERR_UNAVAILABLE;
  if (pem == NULL || out == NULL || written == NULL || pem_len == 0 || pem_len > INT_MAX) return BC_ERR_INVALID;

  o->ERR_clear_error();
  BIO *in = o->BIO_new_mem_buf(pem, (int)pem_len);
  X509 *cert = in == NULL ? NULL : o->PEM_read_bio_X509(in, NULL, bc_refuse_password, NULL);
  int size = cert == NULL ? 0 : o->i2d_X509(cert, NULL);
  int ok = size > 0 && (size_t)size <= out_len;
  if (ok) {
    unsigned char *end = out;
    int n = o->i2d_X509(cert, &end);
    ok = n == size;
    if (ok) *written = (size_t)n;
  }
  o->X509_free(cert);
  o->BIO_free(in);
  o->ERR_clear_error();
  return ok ? BC_OK : BC_ERR_INVALID;
}
#else
typedef int bc_native_tls_unused;
#endif
