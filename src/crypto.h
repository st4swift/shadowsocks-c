#ifndef SS_CRYPTO_H
#define SS_CRYPTO_H

#include "addr.h"
#include "buffer.h"
#include "replay.h"

#include <openssl/evp.h>
#include <stddef.h>
#include <stdint.h>

static constexpr size_t   SS_AEAD_MAX_KEY_LEN      = 32;
static constexpr size_t   SS_AEAD_MAX_SALT_LEN     = 32;
static constexpr size_t   SS_AEAD_NONCE_LEN        = 12;
static constexpr size_t   SS_AEAD_TAG_LEN          = 16;
static constexpr size_t   SS_AEAD_MAX_CHUNK        = 0x3FFF; /* 16'383 bytes (AEAD-2017) */
static constexpr size_t   SS_AEAD2022_MAX_CHUNK    = 0xFFFF; /* 65'535 bytes (SIP022) */

/* SIP022 constants */
static constexpr uint8_t  SS2022_TYPE_CLIENT       = 0x00;
static constexpr uint8_t  SS2022_TYPE_SERVER       = 0x01;
static constexpr int64_t  SS2022_MAX_TIME_DIFF     = 30;
static constexpr uint16_t SS2022_MAX_PADDING_LEN   = 900;
static constexpr size_t   SS2022_REQ_FIXED_HDR_LEN = 11; /* 1B type + 8B timestamp + 2B var_len */
#define SS2022_SESSION_SUBKEY_CTX "shadowsocks 2022 session subkey"

typedef enum : uint8_t {
    SS_CIPHER_NONE = 0,
    /* AEAD-2017 (SIP004) */
    SS_CIPHER_AES_128_GCM,
    SS_CIPHER_AES_192_GCM,
    SS_CIPHER_AES_256_GCM,
    SS_CIPHER_CHACHA20_IETF_POLY1305,
    /* AEAD-2022 (SIP022) */
    SS_CIPHER_2022_BLAKE3_AES_128_GCM,
    SS_CIPHER_2022_BLAKE3_AES_256_GCM,
    SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305,
} ss_cipher_type_t;

typedef enum : int8_t {
    SS_CRYPTO_OK        =  0,
    SS_CRYPTO_ERR       = -1,
    SS_CRYPTO_AUTH_FAIL = -2,
    SS_CRYPTO_REPLAY    = -3,
    SS_CRYPTO_BAD_LEN   = -4,
    SS_CRYPTO_BAD_HDR   = -5,
    SS_CRYPTO_BAD_TIME  = -6,
} ss_crypto_err_t;

typedef struct {
    ss_cipher_type_t type;
    const char *name;
    size_t key_len;
    size_t salt_len;
    size_t nonce_len;
    size_t tag_len;
    size_t max_chunk_len;
    bool is_aead2022;
    const EVP_CIPHER *(*evp_fn)(void);
} ss_cipher_info_t;

typedef struct {
    const ss_cipher_info_t *info;
    uint8_t master_key[SS_AEAD_MAX_KEY_LEN]; /* AEAD-2017 key or SIP022 raw PSK */
} ss_crypto_t;

typedef enum : uint8_t {
    SS_DEC_WAIT_SALT = 0,
    SS_DEC_WAIT_2022_FIXED_HDR,
    SS_DEC_WAIT_2022_VAR_HDR,
    SS_DEC_WAIT_LEN,
    SS_DEC_WAIT_PAYLOAD,
} ss_dec_state_t;

typedef struct {
    const ss_crypto_t *crypto;

    /* Encrypt direction (server -> client) */
    EVP_CIPHER_CTX *enc_ctx;
    uint8_t enc_nonce[SS_AEAD_NONCE_LEN];
    bool enc_initialized;

    /* Decrypt direction (client -> server) */
    EVP_CIPHER_CTX *dec_ctx;
    uint8_t dec_nonce[SS_AEAD_NONCE_LEN];
    uint8_t dec_salt[SS_AEAD_MAX_SALT_LEN];
    ss_dec_state_t dec_state;
    uint16_t expected_len;
    bool salt_verified;

    /* Parsed SIP022 TCP target address from variable-length request header */
    bool has_2022_target;
    ss_addr_t target_2022;
} ss_aead_stream_t;

typedef struct {
    uint8_t client_session_id[8];
    uint64_t packet_id;
    ss_addr_t target;
} ss_udp2022_meta_t;

typedef enum : uint8_t {
    SS_CDEC_WAIT_SALT = 0,
    SS_CDEC_WAIT_2022_RESP_HDR,
    SS_CDEC_WAIT_LEN,
    SS_CDEC_WAIT_PAYLOAD,
} ss_cdec_state_t;

typedef struct {
    const ss_crypto_t *crypto;

    /* Encrypt direction (client -> server) */
    EVP_CIPHER_CTX *enc_ctx;
    uint8_t enc_nonce[SS_AEAD_NONCE_LEN];
    uint8_t req_salt[SS_AEAD_MAX_SALT_LEN];
    bool enc_initialized;

    /* Decrypt direction (server -> client) */
    EVP_CIPHER_CTX *dec_ctx;
    uint8_t dec_nonce[SS_AEAD_NONCE_LEN];
    uint8_t resp_salt[SS_AEAD_MAX_SALT_LEN];
    ss_cdec_state_t dec_state;
    uint16_t expected_len;
    bool salt_verified;
} ss_client_stream_t;

typedef struct {
    uint8_t server_session_id[8];
    uint64_t packet_id;
    uint8_t client_session_id[8];
    ss_addr_t src_addr;
} ss_udp2022_resp_meta_t;

[[nodiscard]] const ss_cipher_info_t *ss_cipher_find(const char *method);
[[nodiscard]] const char *ss_crypto_err_str(ss_crypto_err_t code);

[[nodiscard]] bool ss_evp_bytes_to_key(const uint8_t *password, size_t pw_len,
                                       uint8_t *key, size_t key_len);

[[nodiscard]] bool ss_hkdf_sha1(const uint8_t *salt, size_t salt_len,
                                const uint8_t *ikm, size_t ikm_len,
                                const uint8_t *info, size_t info_len,
                                uint8_t *okm, size_t okm_len);

[[nodiscard]] bool ss_aes_ecb_block(const uint8_t *key, size_t key_len,
                                    const uint8_t in[static 16],
                                    uint8_t out[static 16], bool encrypt);

[[nodiscard]] bool ss_crypto_init(ss_crypto_t *c, const char *method, const char *password);
void ss_crypto_clear(ss_crypto_t *c);

/* Per-TCP-connection AEAD stream (AEAD-2017 & SIP022) */
[[nodiscard]] bool ss_aead_stream_init(ss_aead_stream_t *s, const ss_crypto_t *crypto);
void ss_aead_stream_free(ss_aead_stream_t *s);

[[nodiscard]] ss_crypto_err_t ss_aead_stream_encrypt(ss_aead_stream_t *s,
                                                     const uint8_t *plain, size_t plain_len,
                                                     ss_buf_t *out_cipher);

[[nodiscard]] ss_crypto_err_t ss_aead_stream_decrypt(ss_aead_stream_t *s,
                                                     ss_buf_t *in_cipher,
                                                     ss_buf_t *out_plain,
                                                     ss_replay_filter_t *replay);

/* AEAD-2017 UDP helpers */
[[nodiscard]] ss_crypto_err_t ss_aead_udp_encrypt(const ss_crypto_t *c,
                                                  const uint8_t *plain, size_t plain_len,
                                                  uint8_t *out_pkt, size_t out_cap,
                                                  size_t *out_len);

[[nodiscard]] ss_crypto_err_t ss_aead_udp_decrypt(const ss_crypto_t *c,
                                                  ss_replay_filter_t *replay,
                                                  const uint8_t *pkt, size_t pkt_len,
                                                  uint8_t *out_plain, size_t out_cap,
                                                  size_t *out_len);

/* SIP022 UDP helpers (server side) */
[[nodiscard]] ss_crypto_err_t ss_aead2022_udp_decrypt_client(const ss_crypto_t *c,
                                                             const uint8_t *pkt, size_t pkt_len,
                                                             ss_udp2022_meta_t *meta_out,
                                                             uint8_t *payload_out, size_t payload_cap,
                                                             size_t *payload_len_out);

[[nodiscard]] ss_crypto_err_t ss_aead2022_udp_encrypt_server(const ss_crypto_t *c,
                                                             const uint8_t server_session_id[static 8],
                                                             uint64_t server_packet_id,
                                                             const uint8_t client_session_id[static 8],
                                                             const ss_addr_t *src_addr,
                                                             const uint8_t *payload, size_t payload_len,
                                                             uint8_t *out_pkt, size_t out_cap,
                                                             size_t *out_len);

/* Per-TCP-connection client AEAD stream (AEAD-2017 & SIP022) */
[[nodiscard]] bool ss_client_stream_init(ss_client_stream_t *s, const ss_crypto_t *crypto);
void ss_client_stream_free(ss_client_stream_t *s);

[[nodiscard]] ss_crypto_err_t ss_client_stream_encrypt_init(ss_client_stream_t *s,
                                                            const ss_addr_t *target,
                                                            const uint8_t *initial_plain,
                                                            size_t initial_len,
                                                            ss_buf_t *out_cipher);

[[nodiscard]] ss_crypto_err_t ss_client_stream_encrypt(ss_client_stream_t *s,
                                                       const uint8_t *plain,
                                                       size_t plain_len,
                                                       ss_buf_t *out_cipher);

[[nodiscard]] ss_crypto_err_t ss_client_stream_decrypt(ss_client_stream_t *s,
                                                       ss_buf_t *in_cipher,
                                                       ss_buf_t *out_plain,
                                                       ss_replay_filter_t *replay);

/* SIP022 UDP helpers (client side) */
[[nodiscard]] ss_crypto_err_t ss_aead2022_udp_encrypt_client(const ss_crypto_t *c,
                                                             const uint8_t client_session_id[static 8],
                                                             uint64_t client_packet_id,
                                                             const ss_addr_t *target_addr,
                                                             const uint8_t *payload, size_t payload_len,
                                                             uint8_t *out_pkt, size_t out_cap,
                                                             size_t *out_len);

[[nodiscard]] ss_crypto_err_t ss_aead2022_udp_decrypt_server(const ss_crypto_t *c,
                                                             const uint8_t expected_client_session_id[static 8],
                                                             const uint8_t *pkt, size_t pkt_len,
                                                             ss_udp2022_resp_meta_t *meta_out,
                                                             uint8_t *payload_out, size_t payload_cap,
                                                             size_t *payload_len_out);

#endif /* SS_CRYPTO_H */
