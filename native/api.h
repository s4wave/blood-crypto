/* Runtime-loaded FFI tables for blood-crypto.
 *
 * Backends are probed once per process and dispatched per capability in strict
 * priority order:
 *   1. libsodium
 *   2. rustls (rustls-ffi, TLS 1.3)
 *   3. BoringSSL
 *   4. OpenSSL 3 / 4 (and OpenSSL 3.5+ for QUIC)
 *
 * No build-time headers or link libraries are required for any backend.
 */
#ifndef BLOOD_CRYPTO_API_H
#define BLOOD_CRYPTO_API_H

#include <stddef.h>
#include <stdint.h>

#if !defined(_WIN32) && !defined(__wasm__)
#include <sys/time.h>
#elif defined(_WIN32) || defined(__wasm__)
struct timeval {
  long tv_sec;
  long tv_usec;
};
#endif

/* Status codes returned across the FFI boundary. Keep in sync with native.blood. */
enum {
  BC_OK = 0,
  BC_WANT_INPUT = 1,
  BC_CLOSED = 2,
  BC_ERR_UNAVAILABLE = -1,
  BC_ERR_INVALID = -2,
  BC_ERR_FAILED = -3,
  BC_ERR_REFUSED = -4
};

/* Backend identifiers. Keep in sync with native.blood. */
enum {
  BC_BACKEND_NONE = 0,
  BC_BACKEND_LIBSODIUM = 1,
  BC_BACKEND_RUSTLS = 2,
  BC_BACKEND_BORINGSSL = 3,
  BC_BACKEND_OPENSSL = 4,
  BC_BACKEND_WEBCRYPTO = 5
};

/* Backend availability bitmask flags. */
enum {
  BC_HAS_LIBSODIUM = 1u << 0,
  BC_HAS_RUSTLS = 1u << 1,
  BC_HAS_BORINGSSL = 1u << 2,
  BC_HAS_OPENSSL = 1u << 3,
  BC_HAS_OPENSSL_QUIC = 1u << 4,
  BC_HAS_WEBCRYPTO = 1u << 5
};

/* Capability identifiers for bc_backend_for. Keep in sync with native.blood. */
enum {
  BC_CAP_RANDOM = 1,
  BC_CAP_SHA256 = 2,
  BC_CAP_SHA512 = 3,
  BC_CAP_SHA1 = 4,
  BC_CAP_HMAC_SHA256 = 5,
  BC_CAP_HKDF_SHA256 = 6,
  BC_CAP_SCRYPT = 7,
  BC_CAP_ED25519 = 8,
  BC_CAP_X25519 = 9,
  BC_CAP_CHACHA20_POLY1305 = 10,
  BC_CAP_AES256_GCM = 11,
  BC_CAP_XCHACHA20_POLY1305 = 12,
  BC_CAP_AES256_BLOCK = 13,
  BC_CAP_SHAMIR = 14,
  BC_CAP_TLS = 15,
  BC_CAP_QUIC = 16,
  BC_CAP_HMAC_SHA1 = 17,
  BC_CAP_AES128_CTR = 18,
  BC_CAP_AES128_GCM = 19,
  BC_CAP_DTLS = 20
};

/* AEAD algorithm identifiers. Keep in sync with aead.blood. */
enum {
  BC_AEAD_CHACHA20_POLY1305 = 1,
  BC_AEAD_AES256_GCM = 2,
  BC_AEAD_XCHACHA20_POLY1305 = 3,
  BC_AEAD_AES128_GCM = 4
};

/* Digest algorithm identifiers. Keep in sync with digest.blood. */
enum {
  BC_DIGEST_SHA256 = 1,
  BC_DIGEST_SHA1 = 2,
  BC_DIGEST_SHA512 = 3
};

/* -------------------------------------------------------------------------
 * 1. libsodium
 * ------------------------------------------------------------------------- */
struct bc_sodium_api {
  int (*sodium_init)(void);
  void (*randombytes_buf)(void *, size_t);
  void (*sodium_memzero)(void *, size_t);
  int (*sodium_memcmp)(const void *, const void *, size_t);

  int (*crypto_hash_sha256)(unsigned char *, const unsigned char *, unsigned long long);
  size_t (*crypto_hash_sha256_statebytes)(void);
  int (*crypto_hash_sha256_init)(void *);
  int (*crypto_hash_sha256_update)(void *, const unsigned char *, unsigned long long);
  int (*crypto_hash_sha256_final)(void *, unsigned char *);
  int (*crypto_hash_sha512)(unsigned char *, const unsigned char *, unsigned long long);

  size_t (*crypto_auth_hmacsha256_statebytes)(void);
  int (*crypto_auth_hmacsha256_init)(void *, const unsigned char *, size_t);
  int (*crypto_auth_hmacsha256_update)(void *, const unsigned char *, unsigned long long);
  int (*crypto_auth_hmacsha256_final)(void *, unsigned char *);

  int (*crypto_pwhash_scryptsalsa208sha256_ll)(const uint8_t *, size_t, const uint8_t *, size_t, uint64_t, uint32_t,
                                               uint32_t, uint8_t *, size_t);

  int (*crypto_sign_ed25519_seed_keypair)(unsigned char *, unsigned char *, const unsigned char *);
  int (*crypto_sign_ed25519_detached)(unsigned char *, unsigned long long *, const unsigned char *, unsigned long long,
                                      const unsigned char *);
  int (*crypto_sign_ed25519_verify_detached)(const unsigned char *, const unsigned char *, unsigned long long,
                                             const unsigned char *);
  int (*crypto_sign_ed25519_pk_to_curve25519)(unsigned char *, const unsigned char *);

  int (*crypto_scalarmult_curve25519_base)(unsigned char *, const unsigned char *);
  int (*crypto_scalarmult_curve25519)(unsigned char *, const unsigned char *, const unsigned char *);

  int (*crypto_aead_chacha20poly1305_ietf_encrypt)(unsigned char *, unsigned long long *, const unsigned char *,
                                                   unsigned long long, const unsigned char *, unsigned long long,
                                                   const unsigned char *, const unsigned char *, const unsigned char *);
  int (*crypto_aead_chacha20poly1305_ietf_decrypt)(unsigned char *, unsigned long long *, unsigned char *,
                                                   const unsigned char *, unsigned long long, const unsigned char *,
                                                   unsigned long long, const unsigned char *, const unsigned char *);

  int (*crypto_core_hchacha20)(unsigned char *, const unsigned char *, const unsigned char *, const unsigned char *);

  /* Optional in older libsodium builds (checked individually). */
  int (*crypto_aead_xchacha20poly1305_ietf_encrypt)(unsigned char *, unsigned long long *, const unsigned char *,
                                                    unsigned long long, const unsigned char *, unsigned long long,
                                                    const unsigned char *, const unsigned char *, const unsigned char *);
  int (*crypto_aead_xchacha20poly1305_ietf_decrypt)(unsigned char *, unsigned long long *, unsigned char *,
                                                    const unsigned char *, unsigned long long, const unsigned char *,
                                                    unsigned long long, const unsigned char *, const unsigned char *);
  int (*crypto_aead_aes256gcm_is_available)(void);
  int (*crypto_aead_aes256gcm_encrypt)(unsigned char *, unsigned long long *, const unsigned char *, unsigned long long,
                                       const unsigned char *, unsigned long long, const unsigned char *,
                                       const unsigned char *, const unsigned char *);
  int (*crypto_aead_aes256gcm_decrypt)(unsigned char *, unsigned long long *, unsigned char *, const unsigned char *,
                                       unsigned long long, const unsigned char *, unsigned long long,
                                       const unsigned char *, const unsigned char *);

  void (*crypto_core_ristretto255_scalar_random)(unsigned char *);
  void (*crypto_core_ristretto255_scalar_add)(unsigned char *, const unsigned char *, const unsigned char *);
  void (*crypto_core_ristretto255_scalar_sub)(unsigned char *, const unsigned char *, const unsigned char *);
  void (*crypto_core_ristretto255_scalar_mul)(unsigned char *, const unsigned char *, const unsigned char *);
  int (*crypto_core_ristretto255_scalar_invert)(unsigned char *, const unsigned char *);

  int has_xchacha;
  int has_aes256gcm;
  int has_ristretto;
  size_t sha256_statebytes;
  size_t hmacsha256_statebytes;
};

/* -------------------------------------------------------------------------
 * 2. rustls-ffi (TLS 1.3)
 * ------------------------------------------------------------------------- */
typedef uint32_t rustls_result;
typedef int rustls_io_result;
typedef struct rustls_root_cert_store_builder rustls_root_cert_store_builder;
typedef struct rustls_root_cert_store rustls_root_cert_store;
typedef struct rustls_client_config_builder rustls_client_config_builder;
typedef struct rustls_client_config rustls_client_config;
typedef struct rustls_server_config_builder rustls_server_config_builder;
typedef struct rustls_server_config rustls_server_config;
typedef struct rustls_certified_key rustls_certified_key;
typedef struct rustls_connection rustls_connection;
typedef struct rustls_web_pki_server_cert_verifier_builder rustls_web_pki_server_cert_verifier_builder;
typedef struct rustls_server_cert_verifier rustls_server_cert_verifier;
typedef rustls_io_result (*rustls_read_callback)(void *, uint8_t *, size_t, size_t *);
typedef rustls_io_result (*rustls_write_callback)(void *, const uint8_t *, size_t, size_t *);

struct bc_rustls_api {
  rustls_root_cert_store_builder *(*rustls_root_cert_store_builder_new)(void);
  rustls_result (*rustls_root_cert_store_builder_add_pem)(rustls_root_cert_store_builder *, const uint8_t *, size_t,
                                                          int);
  rustls_result (*rustls_root_cert_store_builder_build)(rustls_root_cert_store_builder *,
                                                        const rustls_root_cert_store **);
  void (*rustls_root_cert_store_builder_free)(rustls_root_cert_store_builder *);
  void (*rustls_root_cert_store_free)(const rustls_root_cert_store *);

  rustls_web_pki_server_cert_verifier_builder *(*rustls_web_pki_server_cert_verifier_builder_new)(
      const rustls_root_cert_store *);
  rustls_result (*rustls_web_pki_server_cert_verifier_builder_build)(rustls_web_pki_server_cert_verifier_builder *,
                                                                     rustls_server_cert_verifier **);
  void (*rustls_web_pki_server_cert_verifier_builder_free)(rustls_web_pki_server_cert_verifier_builder *);
  void (*rustls_server_cert_verifier_free)(rustls_server_cert_verifier *);

  rustls_result (*rustls_client_config_builder_new_custom)(const void *const *, size_t, const uint16_t *, size_t,
                                                           rustls_client_config_builder **);
  void (*rustls_client_config_builder_set_server_verifier)(rustls_client_config_builder *,
                                                           const rustls_server_cert_verifier *);
  const rustls_client_config *(*rustls_client_config_builder_build)(rustls_client_config_builder *);
  void (*rustls_client_config_builder_free)(rustls_client_config_builder *);
  void (*rustls_client_config_free)(const rustls_client_config *);

  rustls_result (*rustls_certified_key_build)(const uint8_t *, size_t, const uint8_t *, size_t,
                                              const rustls_certified_key **);
  void (*rustls_certified_key_free)(const rustls_certified_key *);

  rustls_result (*rustls_server_config_builder_new_custom)(const void *const *, size_t, const uint16_t *, size_t,
                                                           rustls_server_config_builder **);
  rustls_result (*rustls_server_config_builder_set_certified_keys)(rustls_server_config_builder *,
                                                                   const rustls_certified_key *const *, size_t);
  const rustls_server_config *(*rustls_server_config_builder_build)(rustls_server_config_builder *);
  void (*rustls_server_config_builder_free)(rustls_server_config_builder *);
  void (*rustls_server_config_free)(const rustls_server_config *);

  rustls_result (*rustls_client_connection_new)(const rustls_client_config *, const char *, rustls_connection **);
  rustls_result (*rustls_server_connection_new)(const rustls_server_config *, rustls_connection **);
  void (*rustls_connection_free)(rustls_connection *);

  rustls_io_result (*rustls_connection_read_tls)(rustls_connection *, rustls_read_callback, void *, size_t *);
  rustls_io_result (*rustls_connection_write_tls)(rustls_connection *, rustls_write_callback, void *, size_t *);
  rustls_result (*rustls_connection_process_new_packets)(rustls_connection *);
  int (*rustls_connection_wants_read)(const rustls_connection *);
  int (*rustls_connection_wants_write)(const rustls_connection *);
  int (*rustls_connection_is_handshaking)(const rustls_connection *);
  uint16_t (*rustls_connection_get_protocol_version)(const rustls_connection *);
  rustls_result (*rustls_connection_read)(rustls_connection *, uint8_t *, size_t, size_t *);
  rustls_result (*rustls_connection_write)(rustls_connection *, const uint8_t *, size_t, size_t *);
  void (*rustls_connection_send_close_notify)(rustls_connection *);
};

/* -------------------------------------------------------------------------
 * 3 & 4. Shared OpenSSL / BoringSSL opaque types
 * ------------------------------------------------------------------------- */
typedef struct bignum_st BIGNUM;
typedef struct bignum_ctx BN_CTX;
typedef struct engine_st ENGINE;
typedef struct evp_aead_st EVP_AEAD;
typedef struct evp_aead_ctx_st EVP_AEAD_CTX;
typedef struct evp_cipher_ctx_st EVP_CIPHER_CTX;
typedef struct evp_cipher_st EVP_CIPHER;
typedef struct evp_md_ctx_st EVP_MD_CTX;
typedef struct evp_md_st EVP_MD;
typedef struct evp_pkey_ctx_st EVP_PKEY_CTX;
typedef struct evp_pkey_st EVP_PKEY;
typedef struct asn1_object_st ASN1_OBJECT;
typedef struct asn1_string_st ASN1_STRING;
typedef union bio_addr_st BIO_ADDR;
typedef struct bio_method_st BIO_METHOD;
typedef struct bio_st BIO;
typedef struct ssl_ctx_st SSL_CTX;
typedef struct ssl_method_st SSL_METHOD;
typedef struct ssl_st SSL;
typedef struct X509_extension_st X509_EXTENSION;
typedef struct X509_name_st X509_NAME;
typedef struct x509_st X509;
typedef struct x509_store_st X509_STORE;
typedef struct {
  const char *name;
  unsigned long id;
} SRTP_PROTECTION_PROFILE;
typedef int bc_password_cb(char *, int, int, void *);
typedef int bc_verify_cb(void *, void *);
typedef int bc_alpn_cb(SSL *, const unsigned char **, unsigned char *, const unsigned char *, unsigned int, void *);

/* OpenSSL 3.5+ QUIC structures matching openssl/bio.h and openssl/ssl.h. */
typedef struct {
  void *data;
  size_t data_len;
  BIO_ADDR *peer, *local;
  uint64_t flags;
} BIO_MSG;

typedef struct {
  uint64_t error_code, frame_type;
  const char *reason;
  size_t reason_len;
  uint32_t flags;
} SSL_CONN_CLOSE_INFO;

typedef struct {
  uint64_t quic_error_code;
  const char *quic_reason;
} SSL_SHUTDOWN_EX_ARGS;

typedef struct {
  uint64_t quic_error_code;
} SSL_STREAM_RESET_ARGS;

/* Common libcrypto functions shared by BoringSSL and OpenSSL 3/4. */
#define BC_COMMON_CRYPTO_FUNCTIONS(X)                                                                \
  X(void, OPENSSL_cleanse, (void *, size_t))                                                         \
  X(int, CRYPTO_memcmp, (const void *, const void *, size_t))                                        \
  X(void, ERR_clear_error, (void))                                                                   \
  X(int, RAND_bytes, (unsigned char *, int))                                                         \
  X(const EVP_MD *, EVP_sha1, (void))                                                                \
  X(const EVP_MD *, EVP_sha256, (void))                                                              \
  X(const EVP_MD *, EVP_sha512, (void))                                                              \
  X(int, EVP_Digest, (const void *, size_t, unsigned char *, unsigned int *, const EVP_MD *, ENGINE *)) \
  X(EVP_MD_CTX *, EVP_MD_CTX_new, (void))                                                            \
  X(void, EVP_MD_CTX_free, (EVP_MD_CTX *))                                                           \
  X(int, EVP_MD_CTX_copy_ex, (EVP_MD_CTX *, const EVP_MD_CTX *))                                     \
  X(int, EVP_DigestInit_ex, (EVP_MD_CTX *, const EVP_MD *, ENGINE *))                                \
  X(int, EVP_DigestUpdate, (EVP_MD_CTX *, const void *, size_t))                                     \
  X(int, EVP_DigestFinal_ex, (EVP_MD_CTX *, unsigned char *, unsigned int *))                        \
  X(int, SHA256_Init, (void *))                                                                      \
  X(int, SHA256_Update, (void *, const void *, size_t))                                              \
  X(int, SHA256_Final, (unsigned char *, void *))                                                    \
  X(int, EVP_DigestSignInit, (EVP_MD_CTX *, EVP_PKEY_CTX **, const EVP_MD *, ENGINE *, EVP_PKEY *))  \
  X(int, EVP_DigestSign, (EVP_MD_CTX *, unsigned char *, size_t *, const unsigned char *, size_t))   \
  X(int, EVP_DigestVerifyInit, (EVP_MD_CTX *, EVP_PKEY_CTX **, const EVP_MD *, ENGINE *, EVP_PKEY *)) \
  X(int, EVP_DigestVerify, (EVP_MD_CTX *, const unsigned char *, size_t, const unsigned char *, size_t)) \
  X(EVP_PKEY *, EVP_PKEY_new_raw_private_key, (int, ENGINE *, const unsigned char *, size_t))        \
  X(EVP_PKEY *, EVP_PKEY_new_raw_public_key, (int, ENGINE *, const unsigned char *, size_t))         \
  X(int, EVP_PKEY_get_raw_public_key, (const EVP_PKEY *, unsigned char *, size_t *))                 \
  X(void, EVP_PKEY_free, (EVP_PKEY *))                                                               \
  X(EVP_PKEY_CTX *, EVP_PKEY_CTX_new, (EVP_PKEY *, ENGINE *))                                        \
  X(void, EVP_PKEY_CTX_free, (EVP_PKEY_CTX *))                                                       \
  X(int, EVP_PKEY_derive_init, (EVP_PKEY_CTX *))                                                     \
  X(int, EVP_PKEY_derive_set_peer, (EVP_PKEY_CTX *, EVP_PKEY *))                                     \
  X(int, EVP_PKEY_derive, (EVP_PKEY_CTX *, unsigned char *, size_t *))                               \
  X(unsigned char *, HMAC, (const EVP_MD *, const void *, int, const unsigned char *, size_t, unsigned char *, unsigned int *)) \
  X(int, EVP_PBE_scrypt, (const char *, size_t, const unsigned char *, size_t, uint64_t, uint64_t, uint64_t, uint64_t, unsigned char *, size_t)) \
  X(const EVP_CIPHER *, EVP_aes_128_ctr, (void))                                                     \
  X(const EVP_CIPHER *, EVP_aes_256_ecb, (void))                                                     \
  X(const EVP_CIPHER *, EVP_aes_256_gcm, (void))                                                     \
  X(EVP_CIPHER_CTX *, EVP_CIPHER_CTX_new, (void))                                                    \
  X(void, EVP_CIPHER_CTX_free, (EVP_CIPHER_CTX *))                                                   \
  X(int, EVP_CIPHER_CTX_ctrl, (EVP_CIPHER_CTX *, int, int, void *))                                  \
  X(int, EVP_CIPHER_CTX_set_padding, (EVP_CIPHER_CTX *, int))                                        \
  X(int, EVP_CipherInit_ex, (EVP_CIPHER_CTX *, const EVP_CIPHER *, ENGINE *, const unsigned char *, const unsigned char *, int)) \
  X(int, EVP_CipherUpdate, (EVP_CIPHER_CTX *, unsigned char *, int *, const unsigned char *, int))   \
  X(int, EVP_CipherFinal_ex, (EVP_CIPHER_CTX *, unsigned char *, int *))                             \
  X(BN_CTX *, BN_CTX_new, (void))                                                                    \
  X(void, BN_CTX_free, (BN_CTX *))                                                                   \
  X(void, BN_CTX_start, (BN_CTX *))                                                                  \
  X(BIGNUM *, BN_CTX_get, (BN_CTX *))                                                                \
  X(void, BN_CTX_end, (BN_CTX *))                                                                    \
  X(BIGNUM *, BN_new, (void))                                                                        \
  X(void, BN_clear_free, (BIGNUM *))                                                                 \
  X(int, BN_set_word, (BIGNUM *, unsigned long))                                                     \
  X(int, BN_cmp, (const BIGNUM *, const BIGNUM *))                                                   \
  X(int, BN_is_zero, (const BIGNUM *))                                                               \
  X(int, BN_is_one, (const BIGNUM *))                                                                \
  X(int, BN_rshift1, (BIGNUM *, const BIGNUM *))                                                     \
  X(int, BN_nnmod, (BIGNUM *, const BIGNUM *, const BIGNUM *, BN_CTX *))                             \
  X(int, BN_mod_add, (BIGNUM *, const BIGNUM *, const BIGNUM *, const BIGNUM *, BN_CTX *))           \
  X(int, BN_mod_sub, (BIGNUM *, const BIGNUM *, const BIGNUM *, const BIGNUM *, BN_CTX *))           \
  X(int, BN_mod_mul, (BIGNUM *, const BIGNUM *, const BIGNUM *, const BIGNUM *, BN_CTX *))           \
  X(int, BN_mod_exp, (BIGNUM *, const BIGNUM *, const BIGNUM *, const BIGNUM *, BN_CTX *))           \
  X(BIGNUM *, BN_mod_inverse, (BIGNUM *, const BIGNUM *, const BIGNUM *, BN_CTX *))                  \
  X(int, BN_rand_range, (BIGNUM *, const BIGNUM *))                                                  \
  X(BIGNUM *, BN_bin2bn, (const unsigned char *, size_t, BIGNUM *))                                  \
  X(size_t, BN_bn2bin, (const BIGNUM *, unsigned char *))                                            \
  X(int, BN_num_bits, (const BIGNUM *))                                                              \
  X(BIO *, BIO_new, (const BIO_METHOD *))                                                            \
  X(const BIO_METHOD *, BIO_s_mem, (void))                                                           \
  X(BIO *, BIO_new_mem_buf, (const void *, int))                                                     \
  X(int, BIO_free, (BIO *))                                                                          \
  X(int, BIO_read, (BIO *, void *, int))                                                             \
  X(int, BIO_write, (BIO *, const void *, int))                                                      \
  X(size_t, BIO_ctrl_pending, (BIO *))                                                               \
  X(X509 *, PEM_read_bio_X509, (BIO *, X509 **, bc_password_cb *, void *))                           \
  X(int, PEM_write_bio_X509, (BIO *, const X509 *))                                                  \
  X(EVP_PKEY *, PEM_read_bio_PrivateKey, (BIO *, EVP_PKEY **, bc_password_cb *, void *))             \
  X(int, PEM_write_bio_PKCS8PrivateKey, (BIO *, const EVP_PKEY *, const EVP_CIPHER *, const char *, int, bc_password_cb *, void *)) \
  X(X509 *, X509_new, (void))                                                                        \
  X(void, X509_free, (X509 *))                                                                       \
  X(int, X509_set_version, (X509 *, long))                                                           \
  X(ASN1_STRING *, X509_get_serialNumber, (X509 *))                                                  \
  X(int, ASN1_INTEGER_set_uint64, (ASN1_STRING *, uint64_t))                                         \
  X(ASN1_STRING *, X509_getm_notBefore, (const X509 *))                                              \
  X(ASN1_STRING *, X509_getm_notAfter, (const X509 *))                                               \
  X(ASN1_STRING *, X509_gmtime_adj, (ASN1_STRING *, long))                                           \
  X(int, X509_set_pubkey, (X509 *, EVP_PKEY *))                                                      \
  X(X509_NAME *, X509_get_subject_name, (const X509 *))                                              \
  X(int, X509_NAME_add_entry_by_txt, (X509_NAME *, const char *, int, const unsigned char *, int, int, int)) \
  X(int, X509_set_issuer_name, (X509 *, const X509_NAME *))                                          \
  X(X509_EXTENSION *, X509V3_EXT_nconf_nid, (void *, void *, int, const char *))                     \
  X(void, X509_EXTENSION_free, (X509_EXTENSION *))                                                   \
  X(int, X509_add_ext, (X509 *, X509_EXTENSION *, int))                                              \
  X(int, X509_sign, (X509 *, EVP_PKEY *, const EVP_MD *))                                            \
  X(int, X509_STORE_add_cert, (X509_STORE *, X509 *))

#define BC_COMMON_SSL_FUNCTIONS(X)                                                                   \
  X(const SSL_METHOD *, TLS_client_method, (void))                                                   \
  X(const SSL_METHOD *, TLS_server_method, (void))                                                   \
  X(SSL_CTX *, SSL_CTX_new, (const SSL_METHOD *))                                                    \
  X(void, SSL_CTX_free, (SSL_CTX *))                                                                 \
  X(void, SSL_CTX_set_verify, (SSL_CTX *, int, void *))                                              \
  X(X509_STORE *, SSL_CTX_get_cert_store, (const SSL_CTX *))                                         \
  X(int, SSL_CTX_use_certificate, (SSL_CTX *, X509 *))                                               \
  X(int, SSL_CTX_use_PrivateKey, (SSL_CTX *, EVP_PKEY *))                                            \
  X(int, SSL_CTX_check_private_key, (const SSL_CTX *))                                               \
  X(SSL *, SSL_new, (SSL_CTX *))                                                                     \
  X(void, SSL_free, (SSL *))                                                                         \
  X(int, SSL_set1_host, (SSL *, const char *))                                                       \
  X(void, SSL_set_bio, (SSL *, BIO *, BIO *))                                                        \
  X(BIO *, SSL_get_rbio, (const SSL *))                                                              \
  X(BIO *, SSL_get_wbio, (const SSL *))                                                              \
  X(void, SSL_set_connect_state, (SSL *))                                                            \
  X(void, SSL_set_accept_state, (SSL *))                                                             \
  X(int, SSL_do_handshake, (SSL *))                                                                  \
  X(int, SSL_read, (SSL *, void *, int))                                                             \
  X(int, SSL_write, (SSL *, const void *, int))                                                      \
  X(int, SSL_shutdown, (SSL *))                                                                      \
  X(int, SSL_get_error, (const SSL *, int))                                                          \
  X(int, SSL_version, (const SSL *))

/* BoringSSL-specific crypto functions. */
#define BC_BORINGSSL_EXTRA_FUNCTIONS(X)                                                              \
  X(int, HKDF, (uint8_t *, size_t, const EVP_MD *, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t)) \
  X(const EVP_AEAD *, EVP_aead_aes_128_gcm, (void))                                                  \
  X(const EVP_AEAD *, EVP_aead_aes_256_gcm, (void))                                                  \
  X(const EVP_AEAD *, EVP_aead_chacha20_poly1305, (void))                                            \
  X(const EVP_AEAD *, EVP_aead_xchacha20_poly1305, (void))                                           \
  X(EVP_AEAD_CTX *, EVP_AEAD_CTX_new, (const EVP_AEAD *, const uint8_t *, size_t, size_t))           \
  X(void, EVP_AEAD_CTX_free, (EVP_AEAD_CTX *))                                                       \
  X(int, EVP_AEAD_CTX_seal, (const EVP_AEAD_CTX *, uint8_t *, size_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t)) \
  X(int, EVP_AEAD_CTX_open, (const EVP_AEAD_CTX *, uint8_t *, size_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t))

/* BoringSSL-specific SSL functions (BoringSSL exports these directly instead of SSL_CTX_ctrl). */
#define BC_BORINGSSL_SSL_FUNCTIONS(X)                                                                \
  X(int, SSL_CTX_set_min_proto_version, (SSL_CTX *, uint16_t))                                       \
  X(int, SSL_CTX_set_max_proto_version, (SSL_CTX *, uint16_t))                                       \
  X(int, SSL_CTX_add_extra_chain_cert, (SSL_CTX *, X509 *))                                          \
  X(int, SSL_CTX_set_verify_algorithm_prefs, (SSL_CTX *, const uint16_t *, size_t))                  \
  X(int, SSL_set_tlsext_host_name, (SSL *, const char *))

/* OpenSSL 3/4-specific SSL functions. */
#define BC_OPENSSL_SSL_FUNCTIONS(X)                                                                  \
  X(long, SSL_CTX_ctrl, (SSL_CTX *, int, long, void *))                                              \
  X(long, SSL_ctrl, (SSL *, int, long, void *))                                                      \
  X(void, SSL_CTX_set_cert_verify_callback, (SSL_CTX *, bc_verify_cb *, void *))                     \
  X(X509 *, SSL_get0_peer_certificate, (const SSL *))

/* OpenSSL 3/4-specific functions. */
#define BC_OPENSSL_EXTRA_FUNCTIONS(X)                                                                \
  X(unsigned int, OPENSSL_version_major, (void))                                                     \
  X(int, RAND_priv_bytes, (unsigned char *, int))                                                    \
  X(BN_CTX *, BN_CTX_secure_new, (void))                                                             \
  X(BIGNUM *, BN_secure_new, (void))                                                                 \
  X(int, BN_priv_rand_range, (BIGNUM *, const BIGNUM *))                                             \
  X(EVP_PKEY_CTX *, EVP_PKEY_CTX_new_id, (int, ENGINE *))                                            \
  X(int, EVP_PKEY_CTX_set_hkdf_md, (EVP_PKEY_CTX *, const EVP_MD *))                                 \
  X(int, EVP_PKEY_CTX_set1_hkdf_salt, (EVP_PKEY_CTX *, const unsigned char *, int))                  \
  X(int, EVP_PKEY_CTX_set1_hkdf_key, (EVP_PKEY_CTX *, const unsigned char *, int))                   \
  X(int, EVP_PKEY_CTX_add1_hkdf_info, (EVP_PKEY_CTX *, const unsigned char *, int))                  \
  X(const EVP_CIPHER *, EVP_aes_128_gcm, (void))                                                     \
  X(const EVP_CIPHER *, EVP_chacha20, (void))                                                        \
  X(const EVP_CIPHER *, EVP_chacha20_poly1305, (void))                                               \
  X(EVP_PKEY *, EVP_PKEY_Q_keygen, (void *, const char *, const char *, ...))                        \
  X(int, i2d_X509, (const X509 *, unsigned char **))                                                 \
  X(BIO_METHOD *, BIO_meth_new, (int, const char *))                                                 \
  X(void, BIO_meth_free, (BIO_METHOD *))                                                             \
  X(int, BIO_meth_set_read, (BIO_METHOD *, int (*)(BIO *, char *, int)))                             \
  X(int, BIO_meth_set_write, (BIO_METHOD *, int (*)(BIO *, const char *, int)))                      \
  X(int, BIO_meth_set_ctrl, (BIO_METHOD *, long (*)(BIO *, int, long, void *)))                      \
  X(void, BIO_set_data, (BIO *, void *))                                                             \
  X(void *, BIO_get_data, (BIO *))                                                                   \
  X(void, BIO_set_init, (BIO *, int))                                                                \
  X(void, BIO_set_flags, (BIO *, int))                                                               \
  X(void, BIO_clear_flags, (BIO *, int))

/* OpenSSL 3/4 DTLS 1.2 functions. */
#define BC_DTLS_SSL_FUNCTIONS(X)                                                                     \
  X(const SSL_METHOD *, DTLS_method, (void))                                                         \
  X(size_t, DTLS_get_data_mtu, (const SSL *))                                                        \
  X(uint64_t, SSL_CTX_set_options, (SSL_CTX *, uint64_t))                                            \
  X(int, SSL_CTX_set_cipher_list, (SSL_CTX *, const char *))                                         \
  X(int, SSL_CTX_set_tlsext_use_srtp, (SSL_CTX *, const char *))                                     \
  X(SRTP_PROTECTION_PROFILE *, SSL_get_selected_srtp_profile, (SSL *))                               \
  X(int, SSL_export_keying_material, (SSL *, unsigned char *, size_t, const char *, size_t, const unsigned char *, size_t, int)) \
  X(int, SSL_is_init_finished, (const SSL *))

/* OpenSSL 3.5+ QUIC functions. */
#define BC_QUIC_CRYPTO_FUNCTIONS(X)                                                                  \
  X(int, BIO_new_bio_dgram_pair, (BIO **, size_t, BIO **, size_t))                                   \
  X(long, BIO_ctrl, (BIO *, int, long, void *))                                                      \
  X(int, BIO_sendmmsg, (BIO *, BIO_MSG *, size_t, size_t, uint64_t, size_t *))                       \
  X(int, BIO_recvmmsg, (BIO *, BIO_MSG *, size_t, size_t, uint64_t, size_t *))                       \
  X(BIO_ADDR *, BIO_ADDR_new, (void))                                                                \
  X(void, BIO_ADDR_free, (BIO_ADDR *))                                                               \
  X(int, BIO_ADDR_rawmake, (BIO_ADDR *, int, const void *, size_t, unsigned short))                  \
  X(int, BIO_ADDR_rawaddress, (const BIO_ADDR *, void *, size_t *))                                  \
  X(unsigned short, BIO_ADDR_rawport, (const BIO_ADDR *))                                            \
  X(ASN1_STRING *, ASN1_OCTET_STRING_new, (void))                                                    \
  X(int, ASN1_OCTET_STRING_set, (ASN1_STRING *, const unsigned char *, int))                         \
  X(void, ASN1_OCTET_STRING_free, (ASN1_STRING *))                                                   \
  X(X509_EXTENSION *, X509_EXTENSION_create_by_OBJ, (X509_EXTENSION **, const ASN1_OBJECT *, int, ASN1_STRING *)) \
  X(ASN1_STRING *, X509_time_adj_ex, (ASN1_STRING *, int, long, void *))                             \
  X(ASN1_OBJECT *, OBJ_txt2obj, (const char *, int))                                                 \
  X(void, ASN1_OBJECT_free, (ASN1_OBJECT *))                                                         \
  X(EVP_PKEY *, X509_get0_pubkey, (const X509 *))                                                    \
  X(int, i2d_PUBKEY, (const EVP_PKEY *, unsigned char **))                                           \
  X(int, X509_get_ext_by_OBJ, (const X509 *, const ASN1_OBJECT *, int))                              \
  X(X509_EXTENSION *, X509_get_ext, (const X509 *, int))                                             \
  X(ASN1_STRING *, X509_EXTENSION_get_data, (X509_EXTENSION *))                                      \
  X(int, ASN1_STRING_length, (const ASN1_STRING *))                                                  \
  X(const unsigned char *, ASN1_STRING_get0_data, (const ASN1_STRING *))

#define BC_QUIC_SSL_FUNCTIONS(X)                                                                     \
  X(const SSL_METHOD *, OSSL_QUIC_server_method, (void))                                             \
  X(int, SSL_CTX_set_num_tickets, (SSL_CTX *, size_t))                                               \
  X(void, SSL_CTX_set_alpn_select_cb, (SSL_CTX *, bc_alpn_cb *, void *))                             \
  X(int, SSL_set_alpn_protos, (SSL *, const unsigned char *, unsigned int))                          \
  X(SSL *, SSL_new_listener, (SSL_CTX *, uint64_t))                                                  \
  X(SSL *, SSL_new_from_listener, (SSL *, uint64_t))                                                 \
  X(int, SSL_listen, (SSL *))                                                                        \
  X(SSL *, SSL_accept_connection, (SSL *, uint64_t))                                                 \
  X(int, SSL_set1_initial_peer_addr, (SSL *, const BIO_ADDR *))                                      \
  X(int, SSL_set_blocking_mode, (SSL *, int))                                                        \
  X(int, SSL_set_value_uint, (SSL *, uint32_t, uint32_t, uint64_t))                                  \
  X(int, SSL_handle_events, (SSL *))                                                                 \
  X(int, SSL_get_event_timeout, (SSL *, struct timeval *, int *))                                    \
  X(int, SSL_get_conn_close_info, (SSL *, SSL_CONN_CLOSE_INFO *, size_t))                            \
  X(int, SSL_shutdown_ex, (SSL *, uint64_t, const SSL_SHUTDOWN_EX_ARGS *, size_t))                   \
  X(int, SSL_set_default_stream_mode, (SSL *, uint32_t))                                             \
  X(int, SSL_set_incoming_stream_policy, (SSL *, int, uint64_t))                                     \
  X(SSL *, SSL_new_stream, (SSL *, uint64_t))                                                        \
  X(SSL *, SSL_accept_stream, (SSL *, uint64_t))                                                     \
  X(int, SSL_get_stream_type, (SSL *))                                                               \
  X(int, SSL_stream_conclude, (SSL *, uint64_t))                                                     \
  X(int, SSL_stream_reset, (SSL *, const SSL_STREAM_RESET_ARGS *, size_t))                           \
  X(int, SSL_read_ex, (SSL *, void *, size_t, size_t *))                                             \
  X(int, SSL_write_ex, (SSL *, const void *, size_t, size_t *))

struct bc_evp_api {
  int is_boringssl;
  int has_ssl;
  int has_dtls;
  int has_quic;
#define BC_FIELD(result, name, params) result(*name) params;
  BC_COMMON_CRYPTO_FUNCTIONS(BC_FIELD)
  BC_COMMON_SSL_FUNCTIONS(BC_FIELD)
  BC_BORINGSSL_EXTRA_FUNCTIONS(BC_FIELD)
  BC_BORINGSSL_SSL_FUNCTIONS(BC_FIELD)
  BC_OPENSSL_EXTRA_FUNCTIONS(BC_FIELD)
  BC_OPENSSL_SSL_FUNCTIONS(BC_FIELD)
  BC_DTLS_SSL_FUNCTIONS(BC_FIELD)
  BC_QUIC_CRYPTO_FUNCTIONS(BC_FIELD)
  BC_QUIC_SSL_FUNCTIONS(BC_FIELD)
  void (*CRYPTO_hchacha20)(uint8_t *, const uint8_t *, const uint8_t *);
  int (*SHA1_Init)(void *);
  int (*SHA1_Update)(void *, const void *, size_t);
  int (*SHA1_Final)(unsigned char *, void *);
  const EVP_MD *md_sha1;
  const EVP_MD *md_sha256;
  const EVP_MD *md_sha512;
  const EVP_CIPHER *cipher_aes_128_ctr;
  const EVP_CIPHER *cipher_aes_256_ecb;
  const EVP_CIPHER *cipher_aes_128_gcm;
  const EVP_CIPHER *cipher_aes_256_gcm;
  const EVP_CIPHER *cipher_chacha20;
  const EVP_CIPHER *cipher_chacha20_poly1305;
  ASN1_OBJECT *quic_ext_oid;
#undef BC_FIELD
};

#ifndef __wasm__
#include <stdatomic.h>

/* Populates all backend tables once under pthread_once / InitOnceExecuteOnce. */
void bc_load_slow(void);

extern _Atomic int bc_loaded_flag;
extern const struct bc_sodium_api *bc_sodium_cached;
extern const struct bc_rustls_api *bc_rustls_cached;
extern const struct bc_evp_api *bc_boringssl_cached;
extern const struct bc_evp_api *bc_openssl_cached;
extern const struct bc_evp_api *bc_openssl_dtls_cached;
extern const struct bc_evp_api *bc_openssl_quic_cached;
extern const struct bc_evp_api *bc_evp_any_cached;
extern const struct bc_evp_api *bc_evp_ssl_any_cached;

static inline void bc_ensure_loaded(void) {
  if (!atomic_load_explicit(&bc_loaded_flag, memory_order_acquire)) bc_load_slow();
}

/* Accessors for each backend; NULL when that backend is not installed. */
static inline const struct bc_sodium_api *bc_sodium(void) {
  bc_ensure_loaded();
  return bc_sodium_cached;
}

static inline const struct bc_rustls_api *bc_rustls(void) {
  bc_ensure_loaded();
  return bc_rustls_cached;
}

static inline const struct bc_evp_api *bc_boringssl(void) {
  bc_ensure_loaded();
  return bc_boringssl_cached;
}

static inline const struct bc_evp_api *bc_openssl(void) {
  bc_ensure_loaded();
  return bc_openssl_cached;
}

static inline const struct bc_evp_api *bc_openssl_dtls(void) {
  bc_ensure_loaded();
  return bc_openssl_dtls_cached;
}

static inline const struct bc_evp_api *bc_openssl_quic(void) {
  bc_ensure_loaded();
  return bc_openssl_quic_cached;
}

/* Returns BoringSSL if available, else OpenSSL, else NULL. */
static inline const struct bc_evp_api *bc_evp_any(void) {
  bc_ensure_loaded();
  return bc_evp_any_cached;
}

/* Returns BoringSSL with SSL if available, else OpenSSL with SSL, else NULL. */
static inline const struct bc_evp_api *bc_evp_ssl_any(void) {
  bc_ensure_loaded();
  return bc_evp_ssl_any_cached;
}
#endif

/* Key type NIDs differ between BoringSSL (948/949) and OpenSSL 3 (1034/1087). */
static inline int bc_nid_ed25519(const struct bc_evp_api *e) { return e->is_boringssl ? 949 : 1087; }
static inline int bc_nid_x25519(const struct bc_evp_api *e) { return e->is_boringssl ? 948 : 1034; }

/* Non-elided memory zeroing that always works, even with no backend loaded. */
void bc_volatile_zero(uint8_t *data, size_t len);

/* Single-block unkeyed BLAKE3 fast path (len <= 64, out_len <= 64) for native and wasm32. */
void bc_blake3_short(const uint8_t *data, size_t len, uint8_t *out, size_t out_len);

/* Cross-module X25519 and post-quantum hybrid X-Wing entrypoints (native and wasm32). */
int bc_x25519_public(const uint8_t *key, size_t key_len, uint8_t *out, size_t out_len);
int bc_x25519_shared(const uint8_t *key, size_t key_len, const uint8_t *peer, size_t peer_len, uint8_t *out, size_t out_len);
int bc_mlkem768_public(const uint8_t *seed, size_t seed_len, uint8_t *ek, size_t ek_len);
int bc_mlkem768_encapsulate(const uint8_t *ek, size_t ek_len, const uint8_t *m, size_t m_len, uint8_t *ss, size_t ss_len,
                            uint8_t *ct, size_t ct_len);
int bc_mlkem768_decapsulate(const uint8_t *seed, size_t seed_len, const uint8_t *ct, size_t ct_len, uint8_t *ss,
                            size_t ss_len);
int bc_xwing_public(const uint8_t *seed, size_t seed_len, uint8_t *pk, size_t pk_len);
int bc_xwing_encapsulate(const uint8_t *pk, size_t pk_len, const uint8_t *seed, size_t seed_len, uint8_t *ss, size_t ss_len,
                         uint8_t *ct, size_t ct_len);
int bc_xwing_decapsulate(const uint8_t *seed, size_t seed_len, const uint8_t *ct, size_t ct_len, uint8_t *ss, size_t ss_len);

/* PEM password callback that refuses encrypted keys, so OpenSSL never prompts on a terminal. */
int bc_refuse_password(char *buffer, int size, int writing, void *data);

/* Internal fallback for Ed25519->X25519 over BIGNUM (defined in field.c). */
int bc_ed25519_to_x25519_bn(const struct bc_evp_api *e, const uint8_t *key, size_t key_len, uint8_t *out,
                            size_t out_len);

#endif
