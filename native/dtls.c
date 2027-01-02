#ifndef __wasm__
/* DTLS 1.2 over memory datagrams with SRTP key negotiation (OpenSSL 3 / 4).
 *
 * The caller moves datagrams, so nothing here touches a socket. Both sides
 * present a certificate, and any certificate is accepted once the peer proves
 * it holds the key. The caller must compare the peer's fingerprint with the
 * signaled one before it trusts the connection.
 */
#include "api.h"

#ifdef _WIN32
typedef union {
  void *ptr;
} bc_init_once;
typedef int(__stdcall *bc_init_once_fn)(bc_init_once *, void *, void **);
__declspec(dllimport) int __stdcall InitOnceExecuteOnce(bc_init_once *once, bc_init_once_fn fn, void *param,
                                                        void **ctx);
#else
#include <pthread.h>
#endif

#include <limits.h>
#include <stdlib.h>
#include <string.h>

/* Constants from openssl/ssl.h, openssl/dtls1.h and openssl/bio.h. */
enum {
  CTRL_SET_MTU = 17,
  CTRL_SET_SESSION_CACHE_MODE = 44,
  CTRL_DTLS_GET_TIMEOUT = 73,
  CTRL_DTLS_HANDLE_TIMEOUT = 74,
  CTRL_SET_MIN_PROTO = 123,
  CTRL_SET_MAX_PROTO = 124,
  DTLS1_2 = 0xFEFD,
  VERIFY_PEER = 1,
  VERIFY_REQUIRED = 2,
  ERROR_WANT_READ = 2,
  ERROR_ZERO_RETURN = 6,
  BIO_SOURCE_SINK = 0x0400,
  BIO_FLAG_READ = 1,
  BIO_FLAG_SHOULD_RETRY = 8,
  BIO_FLAGS_RETRY = 15,
  BIO_FLUSH = 11
};

#define OPTION_NO_QUERY_MTU ((uint64_t)1 << 12)
#define OPTION_NO_TICKET ((uint64_t)1 << 14)
#define OPTION_NO_RENEGOTIATION ((uint64_t)1 << 30)

/* OpenSSL packs a flight through a 4096-byte buffer, so a larger MTU would split a record between datagrams. */
enum { MIN_MTU = 256, MAX_MTU = 4096, MAX_DATAGRAM = 65535, MAX_QUEUED = 1 << 20, MAX_PACKETS = 1024, MAX_PROFILES = 4 };

struct datagram {
  struct datagram *next;
  size_t len;
  uint8_t data[];
};

struct queue {
  struct datagram *head, *tail;
  size_t bytes;
  size_t count;
};

struct bc_dtls_conn {
  const struct bc_evp_api *o;
  SSL *ssl;
  struct queue in, out;
};

/* push copies a datagram into q, or drops it like a full socket buffer once q reaches MAX_PACKETS or MAX_QUEUED bytes. */
static void push(struct queue *q, const uint8_t *data, size_t len) {
  size_t cost = sizeof(struct datagram) + len;
  if (q->count >= MAX_PACKETS || cost > MAX_QUEUED - q->bytes) return;
  struct datagram *d = malloc(cost);
  if (d == NULL) return;
  d->next = NULL;
  d->len = len;
  memcpy(d->data, data, len);
  if (q->tail == NULL) q->head = d;
  else q->tail->next = d;
  q->tail = d;
  q->bytes += cost;
  q->count += 1;
}

/* pop copies the head datagram into out, truncated to cap, and returns the copied length. q must not be empty. */
static size_t pop(struct queue *q, uint8_t *out, size_t cap) {
  struct datagram *d = q->head;
  size_t len = d->len < cap ? d->len : cap;
  memcpy(out, d->data, len);
  q->head = d->next;
  if (q->head == NULL) q->tail = NULL;
  q->bytes -= sizeof *d + d->len;
  q->count -= 1;
  free(d);
  return len;
}

static void clear(struct queue *q) {
  while (q->head != NULL) {
    struct datagram *next = q->head->next;
    free(q->head);
    q->head = next;
  }
  q->tail = NULL;
  q->bytes = 0;
  q->count = 0;
}

/* These callbacks form a memory BIO that keeps datagram boundaries. A BIO_s_mem would join datagrams, and would
 * count the queued bytes against the MTU of the next flight. */
static int wire_read(BIO *bio, char *out, int cap) {
  const struct bc_evp_api *o = bc_openssl_dtls();
  struct bc_dtls_conn *conn = o->BIO_get_data(bio);
  o->BIO_clear_flags(bio, BIO_FLAGS_RETRY);
  if (cap <= 0 || conn == NULL) return 0;
  if (conn->in.head != NULL) return (int)pop(&conn->in, (uint8_t *)out, (size_t)cap);
  o->BIO_set_flags(bio, BIO_FLAG_READ | BIO_FLAG_SHOULD_RETRY);
  return -1;
}

static int wire_write(BIO *bio, const char *data, int len) {
  const struct bc_evp_api *o = bc_openssl_dtls();
  struct bc_dtls_conn *conn = o->BIO_get_data(bio);
  o->BIO_clear_flags(bio, BIO_FLAGS_RETRY);
  if (len > 0 && conn != NULL) push(&conn->out, (const uint8_t *)data, (size_t)len);
  return len;
}

static long wire_ctrl(BIO *bio, int command, long number, void *pointer) {
  (void)bio, (void)number, (void)pointer;
  return command == BIO_FLUSH;
}

static BIO_METHOD *dtls_bio_method;
#ifdef _WIN32
static bc_init_once dtls_bio_once = {0};
static int __stdcall init_dtls_bio_win32(bc_init_once *once, void *param, void **ctx) {
  (void)once, (void)param, (void)ctx;
  const struct bc_evp_api *o = bc_openssl_dtls();
  if (o != NULL) {
    BIO_METHOD *m = o->BIO_meth_new(BIO_SOURCE_SINK, "blood-crypto datagram");
    if (m != NULL && o->BIO_meth_set_read(m, wire_read) == 1 && o->BIO_meth_set_write(m, wire_write) == 1 &&
        o->BIO_meth_set_ctrl(m, wire_ctrl) == 1) {
      dtls_bio_method = m;
    } else if (m != NULL) {
      o->BIO_meth_free(m);
    }
  }
  return 1;
}
static BIO_METHOD *get_dtls_bio_method(void) {
  (void)InitOnceExecuteOnce(&dtls_bio_once, init_dtls_bio_win32, NULL, NULL);
  return dtls_bio_method;
}
#else
static pthread_once_t dtls_bio_once = PTHREAD_ONCE_INIT;
static void init_dtls_bio_posix(void) {
  const struct bc_evp_api *o = bc_openssl_dtls();
  if (o == NULL) return;
  BIO_METHOD *m = o->BIO_meth_new(BIO_SOURCE_SINK, "blood-crypto datagram");
  if (m != NULL && o->BIO_meth_set_read(m, wire_read) == 1 && o->BIO_meth_set_write(m, wire_write) == 1 &&
      o->BIO_meth_set_ctrl(m, wire_ctrl) == 1) {
    dtls_bio_method = m;
  } else if (m != NULL) {
    o->BIO_meth_free(m);
  }
}
static BIO_METHOD *get_dtls_bio_method(void) {
  (void)pthread_once(&dtls_bio_once, init_dtls_bio_posix);
  return dtls_bio_method;
}
#endif

static int accept_certificate(void *store, void *data) {
  (void)store, (void)data;
  return 1;
}

/* profile_name maps an IANA DTLS-SRTP protection profile ID to its OpenSSL name. */
static const char *profile_name(uint8_t id) {
  switch (id) {
    case 1: return "SRTP_AES128_CM_SHA1_80";
    case 2: return "SRTP_AES128_CM_SHA1_32";
    case 7: return "SRTP_AEAD_AES_128_GCM";
    case 8: return "SRTP_AEAD_AES_256_GCM";
    default: return NULL;
  }
}

static int use_profiles(const struct bc_evp_api *o, SSL_CTX *ctx, const uint8_t *profiles, size_t count) {
  char list[MAX_PROFILES * 32] = "";
  if (count == 0) return 1;
  if (count > MAX_PROFILES) return 0;
  for (size_t i = 0; i < count; i++) {
    const char *name = profile_name(profiles[i]);
    if (name == NULL) return 0;
    if (i != 0) strcat(list, ":");
    strcat(list, name);
  }
  return o->SSL_CTX_set_tlsext_use_srtp(ctx, list) == 0; /* This call returns 0 on success. */
}

static int use_certificate(const struct bc_evp_api *o, SSL_CTX *ctx, const uint8_t *cert_pem, size_t cert_len,
                           const uint8_t *key_pem, size_t key_len) {
  BIO *cert_in = o->BIO_new_mem_buf(cert_pem, (int)cert_len), *key_in = o->BIO_new_mem_buf(key_pem, (int)key_len);
  X509 *cert = cert_in == NULL ? NULL : o->PEM_read_bio_X509(cert_in, NULL, bc_refuse_password, NULL);
  EVP_PKEY *pkey = key_in == NULL ? NULL : o->PEM_read_bio_PrivateKey(key_in, NULL, bc_refuse_password, NULL);
  int ok = cert != NULL && pkey != NULL && o->SSL_CTX_use_certificate(ctx, cert) == 1 &&
           o->SSL_CTX_use_PrivateKey(ctx, pkey) == 1 && o->SSL_CTX_check_private_key(ctx) == 1;
  o->EVP_PKEY_free(pkey);
  o->X509_free(cert);
  o->BIO_free(key_in);
  o->BIO_free(cert_in);
  return ok;
}

/* bc_dtls_context_new builds a context for both roles. profiles lists SRTP protection profile IDs by preference. */
SSL_CTX *bc_dtls_context_new(const uint8_t *cert_pem, size_t cert_len, const uint8_t *key_pem, size_t key_len,
                             const uint8_t *profiles, size_t profile_count) {
  const struct bc_evp_api *o = bc_openssl_dtls();
  if (o == NULL || cert_pem == NULL || key_pem == NULL || (profile_count != 0 && profiles == NULL) || cert_len == 0 ||
      cert_len > INT_MAX || key_len == 0 || key_len > INT_MAX)
    return NULL;
  o->ERR_clear_error();
  SSL_CTX *ctx = o->SSL_CTX_new(o->DTLS_method());
  if (ctx == NULL) return NULL;

  int ok = o->SSL_CTX_ctrl(ctx, CTRL_SET_MIN_PROTO, DTLS1_2, NULL) == 1 &&
           o->SSL_CTX_ctrl(ctx, CTRL_SET_MAX_PROTO, DTLS1_2, NULL) == 1 &&
           o->SSL_CTX_set_cipher_list(ctx, "ECDHE+AESGCM:ECDHE+CHACHA20") == 1 &&
           use_certificate(o, ctx, cert_pem, cert_len, key_pem, key_len) && use_profiles(o, ctx, profiles, profile_count);
  o->ERR_clear_error();
  if (!ok) {
    o->SSL_CTX_free(ctx);
    return NULL;
  }

  /* Every connection runs one full handshake, so exported SRTP keys never change under the caller. */
  o->SSL_CTX_set_options(ctx, OPTION_NO_QUERY_MTU | OPTION_NO_TICKET | OPTION_NO_RENEGOTIATION);
  o->SSL_CTX_ctrl(ctx, CTRL_SET_SESSION_CACHE_MODE, 0, NULL);
  o->SSL_CTX_set_verify(ctx, VERIFY_PEER | VERIFY_REQUIRED, NULL);
  o->SSL_CTX_set_cert_verify_callback(ctx, accept_certificate, NULL);
  return ctx;
}

void bc_dtls_context_free(SSL_CTX *ctx) {
  const struct bc_evp_api *o = bc_openssl_dtls();
  if (o != NULL && ctx != NULL) o->SSL_CTX_free(ctx);
}

void bc_dtls_free(struct bc_dtls_conn *conn) {
  if (conn == NULL) return;
  const struct bc_evp_api *o = conn->o != NULL ? conn->o : bc_openssl_dtls();
  if (o != NULL) o->SSL_free(conn->ssl);
  clear(&conn->in);
  clear(&conn->out);
  free(conn);
}

struct bc_dtls_conn *bc_dtls_new(SSL_CTX *ctx, uint32_t is_client, uint32_t mtu) {
  const struct bc_evp_api *o = bc_openssl_dtls();
  if (o == NULL || ctx == NULL || mtu < MIN_MTU || mtu > MAX_MTU) return NULL;
  BIO_METHOD *method = get_dtls_bio_method();
  if (method == NULL) return NULL;
  struct bc_dtls_conn *conn = calloc(1, sizeof *conn);
  if (conn == NULL) return NULL;
  conn->o = o;

  o->ERR_clear_error();
  conn->ssl = o->SSL_new(ctx);
  BIO *wire = conn->ssl == NULL ? NULL : o->BIO_new(method);
  if (wire != NULL) {
    o->BIO_set_data(wire, conn);
    o->BIO_set_init(wire, 1);
    o->SSL_set_bio(conn->ssl, wire, wire); /* conn->ssl owns wire from here. */
  }
  if (wire == NULL || o->SSL_ctrl(conn->ssl, CTRL_SET_MTU, (long)mtu, NULL) != (long)mtu) {
    bc_dtls_free(conn);
    o->ERR_clear_error();
    return NULL;
  }
  if (is_client) o->SSL_set_connect_state(conn->ssl);
  else o->SSL_set_accept_state(conn->ssl);
  return conn;
}

static int outcome(const struct bc_evp_api *o, SSL *ssl, int result) {
  if (result > 0) return BC_OK;
  int error = o->SSL_get_error(ssl, result);
  o->ERR_clear_error();
  return error == ERROR_WANT_READ ? BC_WANT_INPUT : error == ERROR_ZERO_RETURN ? BC_CLOSED : BC_ERR_REFUSED;
}

int bc_dtls_handshake(struct bc_dtls_conn *conn) {
  if (conn == NULL) return BC_ERR_INVALID;
  const struct bc_evp_api *o = conn->o;
  o->ERR_clear_error();
  return outcome(o, conn->ssl, o->SSL_do_handshake(conn->ssl));
}

int bc_dtls_version(struct bc_dtls_conn *conn) { return conn == NULL ? 0 : conn->o->SSL_version(conn->ssl); }

int bc_dtls_feed(struct bc_dtls_conn *conn, const uint8_t *data, size_t len) {
  if (conn == NULL || (len != 0 && data == NULL) || len > MAX_DATAGRAM) return BC_ERR_INVALID;
  if (len != 0) push(&conn->in, data, len);
  return BC_OK;
}

/* bc_dtls_pending returns the length of the next outgoing datagram, or 0 when none is queued. */
uint64_t bc_dtls_pending(struct bc_dtls_conn *conn) { return (conn == NULL || conn->out.head == NULL) ? 0 : conn->out.head->len; }

int bc_dtls_drain(struct bc_dtls_conn *conn, uint8_t *out, size_t out_len) {
  if (conn == NULL || out == NULL || conn->out.head == NULL || out_len != conn->out.head->len) return BC_ERR_INVALID;
  pop(&conn->out, out, out_len);
  return BC_OK;
}

uint64_t bc_dtls_timeout(struct bc_dtls_conn *conn) {
  if (conn == NULL) return UINT64_MAX;
  struct timeval wait = {0, 0};
  if (conn->o->SSL_ctrl(conn->ssl, CTRL_DTLS_GET_TIMEOUT, 0, &wait) != 1) return UINT64_MAX;
  if (wait.tv_sec < 0 || wait.tv_usec < 0) return 0;
  return (uint64_t)wait.tv_sec * 1000000 + (uint64_t)wait.tv_usec;
}

int bc_dtls_tick(struct bc_dtls_conn *conn) {
  if (conn == NULL) return BC_ERR_INVALID;
  const struct bc_evp_api *o = conn->o;
  o->ERR_clear_error();
  long result = o->SSL_ctrl(conn->ssl, CTRL_DTLS_HANDLE_TIMEOUT, 0, NULL);
  o->ERR_clear_error();
  return result >= 0 ? BC_OK : BC_ERR_FAILED;
}

/* bc_dtls_max_write returns the most plaintext that fits one datagram, or 0 before the handshake finishes. */
uint64_t bc_dtls_max_write(struct bc_dtls_conn *conn) {
  if (conn == NULL) return 0;
  const struct bc_evp_api *o = conn->o;
  return o->SSL_is_init_finished(conn->ssl) ? (uint64_t)o->DTLS_get_data_mtu(conn->ssl) : 0;
}

int bc_dtls_write(struct bc_dtls_conn *conn, const uint8_t *data, size_t len) {
  if (conn == NULL || (len != 0 && data == NULL)) return BC_ERR_INVALID;
  const struct bc_evp_api *o = conn->o;
  if (!o->SSL_is_init_finished(conn->ssl)) return BC_WANT_INPUT;
  if (len == 0 || len > (uint64_t)o->DTLS_get_data_mtu(conn->ssl)) return BC_ERR_INVALID;
  o->ERR_clear_error();
  return outcome(o, conn->ssl, o->SSL_write(conn->ssl, data, (int)len));
}

int bc_dtls_read(struct bc_dtls_conn *conn, uint8_t *out, size_t out_len, size_t *read) {
  if (read != NULL) *read = 0;
  if (conn == NULL || out == NULL || read == NULL || out_len == 0 || out_len > INT_MAX) return BC_ERR_INVALID;
  const struct bc_evp_api *o = conn->o;
  if (!o->SSL_is_init_finished(conn->ssl)) return BC_WANT_INPUT;
  o->ERR_clear_error();
  int n = o->SSL_read(conn->ssl, out, (int)out_len);
  if (n > 0) *read = (size_t)n;
  return outcome(o, conn->ssl, n);
}

/* bc_dtls_srtp_profile returns the negotiated protection profile ID, or 0 when the peers agreed on none. */
uint32_t bc_dtls_srtp_profile(struct bc_dtls_conn *conn) {
  if (conn == NULL) return 0;
  const struct bc_evp_api *o = conn->o;
  if (!o->SSL_is_init_finished(conn->ssl)) return 0;
  const SRTP_PROTECTION_PROFILE *profile = o->SSL_get_selected_srtp_profile(conn->ssl);
  return profile == NULL ? 0 : (uint32_t)profile->id;
}

/* bc_dtls_export runs the RFC 5705 exporter without a context, as RFC 5764 requires for SRTP. */
int bc_dtls_export(struct bc_dtls_conn *conn, const uint8_t *label, size_t label_len, uint8_t *out, size_t out_len) {
  if (conn == NULL || label == NULL || out == NULL || label_len == 0 || out_len == 0) return BC_ERR_INVALID;
  const struct bc_evp_api *o = conn->o;
  if (!o->SSL_is_init_finished(conn->ssl)) return BC_ERR_FAILED;
  o->ERR_clear_error();
  int ok = o->SSL_export_keying_material(conn->ssl, out, out_len, (const char *)label, label_len, NULL, 0, 0) == 1;
  o->ERR_clear_error();
  if (!ok) o->OPENSSL_cleanse(out, out_len);
  return ok ? BC_OK : BC_ERR_FAILED;
}

int bc_dtls_peer_certificate(struct bc_dtls_conn *conn, uint8_t *out, size_t out_len, size_t *written) {
  if (written != NULL) *written = 0;
  if (conn == NULL || out == NULL || written == NULL) return BC_ERR_INVALID;
  const struct bc_evp_api *o = conn->o;
  if (!o->SSL_is_init_finished(conn->ssl)) return BC_ERR_FAILED;
  o->ERR_clear_error();
  X509 *cert = o->SSL_get0_peer_certificate(conn->ssl);
  int size = cert == NULL ? 0 : o->i2d_X509(cert, NULL);
  if (size <= 0 || (size_t)size > out_len) {
    o->ERR_clear_error();
    return BC_ERR_FAILED;
  }
  unsigned char *end = out;
  int n = o->i2d_X509(cert, &end);
  o->ERR_clear_error();
  if (n != size) return BC_ERR_FAILED;
  *written = (size_t)n;
  return BC_OK;
}

int bc_dtls_shutdown(struct bc_dtls_conn *conn) {
  if (conn == NULL) return BC_ERR_INVALID;
  const struct bc_evp_api *o = conn->o;
  o->ERR_clear_error();
  int result = o->SSL_shutdown(conn->ssl);
  o->ERR_clear_error();
  return result >= 0 ? BC_OK : BC_ERR_FAILED;
}

#else
typedef int bc_native_dtls_unused;
#endif
