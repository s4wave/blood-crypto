/* QUIC with mutual TLS 1.3 over memory datagrams (OpenSSL 3.5+).
 *
 * The caller moves datagrams, so nothing here touches a socket.
 */
#ifndef __wasm__
#include "api.h"

#ifdef _WIN32
#define AF_INET 2
#define AF_INET6 23
static uint16_t bc_bswap16(uint16_t value) { return (uint16_t)((value << 8) | (value >> 8)); }
#define htons(x) bc_bswap16(x)
#define ntohs(x) bc_bswap16(x)
#else
#include <arpa/inet.h>
#include <sys/socket.h>
#endif

#include <limits.h>
#include <stdlib.h>
#include <string.h>

enum {
  CTRL_MODE = 33,
  MODE_PARTIAL_WRITE = 1,
  VERIFY_PEER = 1,
  VERIFY_REQUIRED = 2,
  ALPN_OK = 0,
  ALPN_FATAL = 2,
  ERROR_WANT_READ = 2,
  ERROR_WANT_WRITE = 3,
  ERROR_ZERO_RETURN = 6,
  FLAG_NO_BLOCK = 1,
  LISTENER_NO_VALIDATE = 2,
  STREAM_NO_BLOCK = 2,
  STREAM_MODE_NONE = 0,
  STREAM_POLICY_ACCEPT = 1,
  STREAM_TYPE_BIDI = 3,
  SHUTDOWN_RAPID = 1,
  SHUTDOWN_NO_FLUSH = 2,
  SHUTDOWN_NO_BLOCK = 4,
  VALUE_CLASS_GENERIC = 0,
  VALUE_CLASS_REQUEST = 1,
  VALUE_IDLE_TIMEOUT = 5,
  VALUE_EVENT_MODE = 6,
  EVENT_MODE_EXPLICIT = 2,
  CTRL_DGRAM_SET_MTU = 42,
  CTRL_DGRAM_LOCAL_ADDR_ENABLE = 84,
  CTRL_DGRAM_SET_CAPS = 87,
  DGRAM_ALL_CAPS = 15,
  PKEY_ED25519 = 1087,
  MBSTRING_UTF8 = 0x1000,
  CERTIFICATE_DAYS = 36500,
  MAX_EXTENSION = 24576,
  WIRE_BUFFER = 1 << 20
};

/* ALPN list with single entry "bifrost". */
static const unsigned char ALPN[] = {7, 'b', 'i', 'f', 'r', 'o', 's', 't'};

struct bc_quic {
  const struct bc_evp_api *o;
  SSL *listener;
  BIO *wire;
  BIO_ADDR *rx_peer;
  BIO_ADDR *tx_peer;
  uint8_t rx_addr[16];
  size_t rx_addr_len;
  uint32_t rx_port;
};

static int accept_certificate(void *store, void *data) {
  (void)store, (void)data;
  return 1;
}

static int select_protocol(SSL *ssl, const unsigned char **out, unsigned char *out_len, const unsigned char *in,
                           unsigned int in_len, void *data) {
  (void)ssl, (void)data;
  for (unsigned int i = 0; i < in_len;) {
    unsigned int entry_len = in[i];
    if (entry_len > in_len - i - 1u) break;
    if (entry_len == ALPN[0] && memcmp(in + i + 1u, ALPN + 1, ALPN[0]) == 0) {
      *out = ALPN + 1;
      *out_len = ALPN[0];
      return ALPN_OK;
    }
    i += 1u + entry_len;
  }
  return ALPN_FATAL;
}

/* add_key_extension attaches value as the raw DER octets of EXTENSION_OID without stack scratch buffers. */
static int add_key_extension(const struct bc_evp_api *o, X509 *cert, const uint8_t *value, size_t len) {
  if (value == NULL || len == 0 || len > MAX_EXTENSION || o->quic_ext_oid == NULL) return 0;
  ASN1_STRING *octet = o->ASN1_OCTET_STRING_new();
  X509_EXTENSION *extension = NULL;
  int ok = octet != NULL && o->ASN1_OCTET_STRING_set(octet, value, (int)len) == 1;
  if (ok) {
    extension = o->X509_EXTENSION_create_by_OBJ(NULL, o->quic_ext_oid, 0, octet);
    ok = extension != NULL && o->X509_add_ext(cert, extension, -1) == 1;
  }
  o->X509_EXTENSION_free(extension);
  o->ASN1_OCTET_STRING_free(octet);
  return ok;
}

static int use_identity(const struct bc_evp_api *o, SSL_CTX *ctx, const uint8_t *seed, const uint8_t *extension,
                        size_t extension_len) {
  uint64_t serial = 0;
  if (o->RAND_priv_bytes((unsigned char *)&serial, sizeof serial) != 1) return 0;
  serial = (serial >> 1) | 1;

  EVP_PKEY *pkey = o->EVP_PKEY_new_raw_private_key(PKEY_ED25519, NULL, seed, 32);
  X509 *cert = o->X509_new();
  X509_NAME *name = cert == NULL ? NULL : o->X509_get_subject_name(cert);
  int ok = pkey != NULL && name != NULL && o->X509_set_version(cert, 2) == 1 &&
           o->ASN1_INTEGER_set_uint64(o->X509_get_serialNumber(cert), serial) == 1 &&
           o->X509_gmtime_adj(o->X509_getm_notBefore(cert), -3600) != NULL &&
           o->X509_time_adj_ex(o->X509_getm_notAfter(cert), CERTIFICATE_DAYS, 0, NULL) != NULL &&
           o->X509_set_pubkey(cert, pkey) == 1 &&
           o->X509_NAME_add_entry_by_txt(name, "serialNumber", MBSTRING_UTF8, (const unsigned char *)"1", -1, -1, 0) == 1 &&
           o->X509_set_issuer_name(cert, name) == 1 && add_key_extension(o, cert, extension, extension_len) &&
           o->X509_sign(cert, pkey, NULL) > 0 && o->SSL_CTX_use_certificate(ctx, cert) == 1 &&
           o->SSL_CTX_use_PrivateKey(ctx, pkey) == 1;
  o->X509_free(cert);
  o->EVP_PKEY_free(pkey);
  return ok;
}

SSL_CTX *bc_quic_identity_new(const uint8_t *seed, size_t seed_len, const uint8_t *extension, size_t extension_len) {
  const struct bc_evp_api *o = bc_openssl_quic();
  if (o == NULL || seed == NULL || seed_len != 32 || extension == NULL || extension_len == 0 ||
      extension_len > MAX_EXTENSION) {
    return NULL;
  }
  o->ERR_clear_error();
  SSL_CTX *ctx = o->SSL_CTX_new(o->OSSL_QUIC_server_method());
  if (ctx == NULL) return NULL;
  if (!use_identity(o, ctx, seed, extension, extension_len) || o->SSL_CTX_set_num_tickets(ctx, 0) != 1) {
    o->SSL_CTX_free(ctx);
    o->ERR_clear_error();
    return NULL;
  }
  o->SSL_CTX_set_verify(ctx, VERIFY_PEER | VERIFY_REQUIRED, NULL);
  o->SSL_CTX_set_cert_verify_callback(ctx, accept_certificate, NULL);
  o->SSL_CTX_set_alpn_select_cb(ctx, select_protocol, NULL);
  return ctx;
}

void bc_quic_identity_free(SSL_CTX *identity) {
  const struct bc_evp_api *o = bc_openssl_quic();
  if (o != NULL && identity != NULL) o->SSL_CTX_free(identity);
}

void bc_quic_free(struct bc_quic *endpoint) {
  if (endpoint == NULL) return;
  const struct bc_evp_api *o = endpoint->o != NULL ? endpoint->o : bc_openssl_quic();
  if (o != NULL) {
    o->SSL_free(endpoint->listener);
    o->BIO_free(endpoint->wire);
    o->BIO_ADDR_free(endpoint->rx_peer);
    o->BIO_ADDR_free(endpoint->tx_peer);
  }
  free(endpoint);
}

struct bc_quic *bc_quic_new(SSL_CTX *identity, uint32_t mtu, uint32_t validate) {
  const struct bc_evp_api *o = bc_openssl_quic();
  if (o == NULL || identity == NULL || mtu < 1200 || mtu > 65527) return NULL;
  struct bc_quic *endpoint = calloc(1, sizeof *endpoint);
  if (endpoint == NULL) return NULL;
  endpoint->o = o;

  o->ERR_clear_error();
  BIO *inner = NULL;
  endpoint->rx_peer = o->BIO_ADDR_new();
  endpoint->tx_peer = o->BIO_ADDR_new();
  int ok = endpoint->rx_peer != NULL && endpoint->tx_peer != NULL &&
           o->BIO_new_bio_dgram_pair(&inner, WIRE_BUFFER, &endpoint->wire, WIRE_BUFFER) == 1;
  if (ok) endpoint->listener = o->SSL_new_listener(identity, validate ? 0 : LISTENER_NO_VALIDATE);
  if (endpoint->listener == NULL) {
    o->BIO_free(inner);
    bc_quic_free(endpoint);
    return NULL;
  }

  o->SSL_set_bio(endpoint->listener, inner, inner);
  ok = o->BIO_ctrl(inner, CTRL_DGRAM_SET_CAPS, DGRAM_ALL_CAPS, NULL) == 1 &&
       o->BIO_ctrl(endpoint->wire, CTRL_DGRAM_SET_CAPS, DGRAM_ALL_CAPS, NULL) == 1 &&
       o->BIO_ctrl(endpoint->wire, CTRL_DGRAM_LOCAL_ADDR_ENABLE, 1, NULL) == 1 &&
       o->BIO_ctrl(inner, CTRL_DGRAM_SET_MTU, (long)mtu, NULL) == 1 && o->SSL_set_blocking_mode(endpoint->listener, 0) == 1 &&
       o->SSL_listen(endpoint->listener) == 1;
  o->ERR_clear_error();
  if (ok) return endpoint;
  bc_quic_free(endpoint);
  return NULL;
}

/* set_rx_peer updates endpoint->rx_peer only when address or port changes to skip repeated BIO_ADDR_clear calls. */
static int set_rx_peer(struct bc_quic *endpoint, const uint8_t *address, size_t len, uint32_t port) {
  if (endpoint == NULL || address == NULL || (len != 4 && len != 16) || port > 65535) return 0;
  if (endpoint->rx_addr_len == len && endpoint->rx_port == port && memcmp(endpoint->rx_addr, address, len) == 0) {
    return 1;
  }
  if (endpoint->o->BIO_ADDR_rawmake(endpoint->rx_peer, len == 4 ? AF_INET : AF_INET6, address, len,
                                    htons((uint16_t)port)) != 1) {
    endpoint->rx_addr_len = 0;
    return 0;
  }
  memcpy(endpoint->rx_addr, address, len);
  endpoint->rx_addr_len = len;
  endpoint->rx_port = port;
  return 1;
}

int bc_quic_feed(struct bc_quic *endpoint, const uint8_t *address, size_t address_len, uint32_t port, const uint8_t *data,
                 size_t len) {
  if (endpoint == NULL) return bc_openssl_quic() == NULL ? BC_ERR_UNAVAILABLE : BC_ERR_INVALID;
  const struct bc_evp_api *o = endpoint->o;
  size_t done = 0;
  if ((data == NULL && len > 0) || !set_rx_peer(endpoint, address, address_len, port)) return BC_ERR_INVALID;
  BIO_MSG message = {.data = (void *)(uintptr_t)data, .data_len = len, .local = endpoint->rx_peer};
  if (o->BIO_sendmmsg(endpoint->wire, &message, sizeof message, 1, 0, &done) != 1) o->ERR_clear_error();
  return BC_OK;
}

int bc_quic_drain(struct bc_quic *endpoint, uint8_t *address, size_t address_cap, size_t *address_len, uint32_t *port,
                  uint8_t *out, size_t out_cap, size_t *out_len) {
  if (address_len != NULL) *address_len = 0;
  if (port != NULL) *port = 0;
  if (out_len != NULL) *out_len = 0;
  if (endpoint == NULL) return bc_openssl_quic() == NULL ? BC_ERR_UNAVAILABLE : BC_ERR_INVALID;
  if (address == NULL || address_len == NULL || port == NULL || out == NULL || out_len == NULL || address_cap < 16) {
    return BC_ERR_INVALID;
  }
  const struct bc_evp_api *o = endpoint->o;
  size_t done = 0;
  BIO_MSG message = {.data = out, .data_len = out_cap, .local = endpoint->tx_peer};
  if (o->BIO_recvmmsg(endpoint->wire, &message, sizeof message, 1, 0, &done) != 1 || done != 1) {
    o->ERR_clear_error();
    return BC_WANT_INPUT;
  }
  /* Query the required address length before writing so an unexpected family can never overrun address_cap. */
  size_t need = 0;
  if (o->BIO_ADDR_rawaddress(endpoint->tx_peer, NULL, &need) != 1 || (need != 4 && need != 16) || need > address_cap ||
      o->BIO_ADDR_rawaddress(endpoint->tx_peer, address, address_len) != 1 || *address_len != need) {
    *address_len = 0;
    return BC_ERR_FAILED;
  }
  *port = ntohs(o->BIO_ADDR_rawport(endpoint->tx_peer));
  *out_len = message.data_len;
  return BC_OK;
}

int bc_quic_tick(struct bc_quic *endpoint) {
  if (endpoint == NULL) return bc_openssl_quic() == NULL ? BC_ERR_UNAVAILABLE : BC_ERR_INVALID;
  const struct bc_evp_api *o = endpoint->o;
  int ok = o->SSL_handle_events(endpoint->listener) == 1;
  if (!ok) o->ERR_clear_error();
  return ok ? BC_OK : BC_ERR_FAILED;
}

uint64_t bc_quic_timeout(struct bc_quic *endpoint) {
  if (endpoint == NULL) return UINT64_MAX;
  struct timeval wait = {0, 0};
  int infinite = 0;
  if (endpoint->o->SSL_get_event_timeout(endpoint->listener, &wait, &infinite) != 1 || infinite) return UINT64_MAX;
  return (uint64_t)wait.tv_sec * 1000000 + (uint64_t)wait.tv_usec;
}

static int prepare(const struct bc_evp_api *o, SSL *connection) {
  return o->SSL_set_blocking_mode(connection, 0) == 1 &&
         o->SSL_set_value_uint(connection, VALUE_CLASS_GENERIC, VALUE_EVENT_MODE, EVENT_MODE_EXPLICIT) == 1 &&
         o->SSL_set_default_stream_mode(connection, STREAM_MODE_NONE) == 1 &&
         o->SSL_set_incoming_stream_policy(connection, STREAM_POLICY_ACCEPT, 0) == 1;
}

SSL *bc_quic_dial(struct bc_quic *endpoint, const uint8_t *address, size_t address_len, uint32_t port, uint64_t idle_ms) {
  if (!set_rx_peer(endpoint, address, address_len, port)) return NULL;
  const struct bc_evp_api *o = endpoint->o;
  o->ERR_clear_error();
  SSL *connection = o->SSL_new_from_listener(endpoint->listener, 0);
  if (connection == NULL) return NULL;
  if (prepare(o, connection) && o->SSL_set_value_uint(connection, VALUE_CLASS_REQUEST, VALUE_IDLE_TIMEOUT, idle_ms) == 1 &&
      o->SSL_set1_initial_peer_addr(connection, endpoint->rx_peer) == 1 &&
      o->SSL_set_alpn_protos(connection, ALPN, sizeof ALPN) == 0) {
    o->SSL_set_connect_state(connection);
    return connection;
  }
  o->ERR_clear_error();
  o->SSL_free(connection);
  return NULL;
}

SSL *bc_quic_accept(struct bc_quic *endpoint) {
  if (endpoint == NULL) return NULL;
  const struct bc_evp_api *o = endpoint->o;
  o->ERR_clear_error();
  SSL *connection = o->SSL_accept_connection(endpoint->listener, FLAG_NO_BLOCK);
  if (connection != NULL && !prepare(o, connection)) {
    o->SSL_free(connection);
    connection = NULL;
  }
  o->ERR_clear_error();
  return connection;
}

void bc_quic_release(SSL *ssl) {
  const struct bc_evp_api *o = bc_openssl_quic();
  if (o == NULL || ssl == NULL) return;
  o->SSL_free(ssl);
  o->ERR_clear_error();
}

static int outcome(const struct bc_evp_api *o, SSL *ssl, int result) {
  if (result == 1) return BC_OK;
  int error = o->SSL_get_error(ssl, result);
  o->ERR_clear_error();
  if (error == ERROR_WANT_READ || error == ERROR_WANT_WRITE) return BC_WANT_INPUT;
  return error == ERROR_ZERO_RETURN ? BC_CLOSED : BC_ERR_REFUSED;
}

int bc_quic_handshake(SSL *connection) {
  const struct bc_evp_api *o = bc_openssl_quic();
  if (o == NULL) return BC_ERR_UNAVAILABLE;
  if (connection == NULL) return BC_ERR_INVALID;
  o->ERR_clear_error();
  return outcome(o, connection, o->SSL_do_handshake(connection));
}

int bc_quic_closed(SSL *connection) {
  const struct bc_evp_api *o = bc_openssl_quic();
  if (o == NULL || connection == NULL) return 1;
  SSL_CONN_CLOSE_INFO info;
  int closed = o->SSL_get_conn_close_info(connection, &info, sizeof info) == 1;
  o->ERR_clear_error();
  return closed;
}

int bc_quic_certificate(SSL *connection, uint8_t *key, size_t key_cap, size_t *key_len, uint8_t *extension,
                        size_t extension_cap, size_t *extension_len) {
  if (key_len != NULL) *key_len = 0;
  if (extension_len != NULL) *extension_len = 0;
  const struct bc_evp_api *o = bc_openssl_quic();
  if (o == NULL) return BC_ERR_UNAVAILABLE;
  if (connection == NULL || key == NULL || key_len == NULL || extension == NULL || extension_len == NULL) {
    return BC_ERR_INVALID;
  }
  X509 *cert = o->SSL_get0_peer_certificate(connection);
  const ASN1_OBJECT *oid = o->quic_ext_oid;
  int result = BC_ERR_REFUSED;
  if (cert != NULL && oid != NULL) {
    EVP_PKEY *pubkey = o->X509_get0_pubkey(cert);
    int size = pubkey == NULL ? 0 : o->i2d_PUBKEY(pubkey, NULL);
    int at = o->X509_get_ext_by_OBJ(cert, oid, -1);
    int dup = at < 0 ? -1 : o->X509_get_ext_by_OBJ(cert, oid, at);
    ASN1_STRING *value = (at < 0 || dup >= 0) ? NULL : o->X509_EXTENSION_get_data(o->X509_get_ext(cert, at));
    int value_len = value == NULL ? 0 : o->ASN1_STRING_length(value);
    const unsigned char *value_data = value == NULL ? NULL : o->ASN1_STRING_get0_data(value);
    if (size > 0 && (size_t)size <= key_cap && value_data != NULL && value_len > 0 &&
        (size_t)value_len <= MAX_EXTENSION && (size_t)value_len <= extension_cap) {
      unsigned char *end = key;
      int written = o->i2d_PUBKEY(pubkey, &end);
      if (written == size) {
        memcpy(extension, value_data, (size_t)value_len);
        *key_len = (size_t)written;
        *extension_len = (size_t)value_len;
        result = BC_OK;
      }
    }
  }
  if (result != BC_OK) o->ERR_clear_error();
  return result;
}

int bc_quic_close(SSL *connection, uint64_t code, uint32_t force) {
  const struct bc_evp_api *o = bc_openssl_quic();
  if (o == NULL) return BC_ERR_UNAVAILABLE;
  if (connection == NULL) return BC_ERR_INVALID;
  SSL_SHUTDOWN_EX_ARGS args = {code, ""};
  o->ERR_clear_error();
  int result =
      o->SSL_shutdown_ex(connection, SHUTDOWN_RAPID | SHUTDOWN_NO_BLOCK | (force ? SHUTDOWN_NO_FLUSH : 0), &args, sizeof args);
  o->ERR_clear_error();
  return result < 0 ? BC_ERR_FAILED : result == 0 ? BC_WANT_INPUT : BC_OK;
}

static SSL *own_stream(const struct bc_evp_api *o, SSL *stream) {
  if (stream != NULL) o->SSL_ctrl(stream, CTRL_MODE, MODE_PARTIAL_WRITE, NULL);
  o->ERR_clear_error();
  return stream;
}

SSL *bc_quic_open_stream(SSL *connection) {
  const struct bc_evp_api *o = bc_openssl_quic();
  if (o == NULL || connection == NULL) return NULL;
  return own_stream(o, o->SSL_new_stream(connection, STREAM_NO_BLOCK));
}

SSL *bc_quic_accept_stream(SSL *connection) {
  const struct bc_evp_api *o = bc_openssl_quic();
  if (o == NULL || connection == NULL) return NULL;
  SSL *stream;
  while ((stream = o->SSL_accept_stream(connection, FLAG_NO_BLOCK)) != NULL &&
         o->SSL_get_stream_type(stream) != STREAM_TYPE_BIDI)
    o->SSL_free(stream);
  return own_stream(o, stream);
}

int bc_quic_write(SSL *stream, const uint8_t *data, size_t len, size_t *written) {
  const struct bc_evp_api *o = bc_openssl_quic();
  if (written != NULL) *written = 0;
  if (o == NULL) return BC_ERR_UNAVAILABLE;
  if (stream == NULL || written == NULL || (len != 0 && data == NULL)) return BC_ERR_INVALID;
  if (len == 0) return BC_OK;
  o->ERR_clear_error();
  return outcome(o, stream, o->SSL_write_ex(stream, data, len, written));
}

int bc_quic_read(SSL *stream, uint8_t *out, size_t out_len, size_t *read) {
  const struct bc_evp_api *o = bc_openssl_quic();
  if (read != NULL) *read = 0;
  if (o == NULL) return BC_ERR_UNAVAILABLE;
  if (stream == NULL || read == NULL || (out_len != 0 && out == NULL)) return BC_ERR_INVALID;
  o->ERR_clear_error();
  return outcome(o, stream, o->SSL_read_ex(stream, out, out_len, read));
}

int bc_quic_finish(SSL *stream) {
  const struct bc_evp_api *o = bc_openssl_quic();
  if (o == NULL) return BC_ERR_UNAVAILABLE;
  if (stream == NULL) return BC_ERR_INVALID;
  int ok = o->SSL_stream_conclude(stream, 0) == 1;
  o->ERR_clear_error();
  return ok ? BC_OK : BC_ERR_FAILED;
}

void bc_quic_reset(SSL *stream, uint64_t code) {
  const struct bc_evp_api *o = bc_openssl_quic();
  if (o == NULL || stream == NULL) return;
  SSL_STREAM_RESET_ARGS args = {code};
  int ok = o->SSL_stream_reset(stream, &args, sizeof args);
  (void)ok;
  o->ERR_clear_error();
}
#else
typedef int bc_native_quic_unused;
#endif
