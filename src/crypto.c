#include "crypto.h"
#include "base64.h"
#include "blake3.h"
#include "xchacha20.h"

#include <limits.h>
#include <openssl/crypto.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

static constexpr uint8_t SS_SUBKEY_INFO[] = "ss-subkey";
static constexpr size_t  SS_SUBKEY_INFO_LEN = sizeof(SS_SUBKEY_INFO) - 1;

static const ss_cipher_info_t g_ciphers[] = {
    /* AEAD-2017 (SIP004) */
    {
        .type = SS_CIPHER_AES_128_GCM,
        .name = "aes-128-gcm",
        .key_len = 16,
        .salt_len = 16,
        .nonce_len = 12,
        .tag_len = 16,
        .max_chunk_len = SS_AEAD_MAX_CHUNK,
        .is_aead2022 = false,
        .evp_fn = EVP_aes_128_gcm,
    },
    {
        .type = SS_CIPHER_AES_192_GCM,
        .name = "aes-192-gcm",
        .key_len = 24,
        .salt_len = 24,
        .nonce_len = 12,
        .tag_len = 16,
        .max_chunk_len = SS_AEAD_MAX_CHUNK,
        .is_aead2022 = false,
        .evp_fn = EVP_aes_192_gcm,
    },
    {
        .type = SS_CIPHER_AES_256_GCM,
        .name = "aes-256-gcm",
        .key_len = 32,
        .salt_len = 32,
        .nonce_len = 12,
        .tag_len = 16,
        .max_chunk_len = SS_AEAD_MAX_CHUNK,
        .is_aead2022 = false,
        .evp_fn = EVP_aes_256_gcm,
    },
    {
        .type = SS_CIPHER_CHACHA20_IETF_POLY1305,
        .name = "chacha20-ietf-poly1305",
        .key_len = 32,
        .salt_len = 32,
        .nonce_len = 12,
        .tag_len = 16,
        .max_chunk_len = SS_AEAD_MAX_CHUNK,
        .is_aead2022 = false,
        .evp_fn = EVP_chacha20_poly1305,
    },
    /* AEAD-2022 (SIP022) */
    {
        .type = SS_CIPHER_2022_BLAKE3_AES_128_GCM,
        .name = "2022-blake3-aes-128-gcm",
        .key_len = 16,
        .salt_len = 16,
        .nonce_len = 12,
        .tag_len = 16,
        .max_chunk_len = SS_AEAD2022_MAX_CHUNK,
        .is_aead2022 = true,
        .evp_fn = EVP_aes_128_gcm,
    },
    {
        .type = SS_CIPHER_2022_BLAKE3_AES_256_GCM,
        .name = "2022-blake3-aes-256-gcm",
        .key_len = 32,
        .salt_len = 32,
        .nonce_len = 12,
        .tag_len = 16,
        .max_chunk_len = SS_AEAD2022_MAX_CHUNK,
        .is_aead2022 = true,
        .evp_fn = EVP_aes_256_gcm,
    },
    {
        .type = SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305,
        .name = "2022-blake3-chacha20-poly1305",
        .key_len = 32,
        .salt_len = 32,
        .nonce_len = 12,
        .tag_len = 16,
        .max_chunk_len = SS_AEAD2022_MAX_CHUNK,
        .is_aead2022 = true,
        .evp_fn = EVP_chacha20_poly1305,
    },
};

[[nodiscard]] static inline uint16_t read_u16be(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static inline void write_u16be(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8) & 0xFFU);
    p[1] = (uint8_t)(v & 0xFFU);
}

[[nodiscard]] static inline uint64_t read_u64be(const uint8_t *p) {
    return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] << 8)  | ((uint64_t)p[7]);
}

static inline void write_u64be(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)((v >> 56) & 0xFFU);
    p[1] = (uint8_t)((v >> 48) & 0xFFU);
    p[2] = (uint8_t)((v >> 40) & 0xFFU);
    p[3] = (uint8_t)((v >> 32) & 0xFFU);
    p[4] = (uint8_t)((v >> 24) & 0xFFU);
    p[5] = (uint8_t)((v >> 16) & 0xFFU);
    p[6] = (uint8_t)((v >> 8)  & 0xFFU);
    p[7] = (uint8_t)(v & 0xFFU);
}

[[nodiscard]] static bool check_timestamp_2022(uint64_t ts) {
    if (ts > (uint64_t)INT64_MAX) {
        return false;
    }
    int64_t now = (int64_t)time(nullptr);
    int64_t diff = now - (int64_t)ts;
    if (diff < 0) {
        diff = -diff;
    }
    return diff <= SS2022_MAX_TIME_DIFF;
}

const ss_cipher_info_t *ss_cipher_find(const char *method) {
    if (method == nullptr) {
        return nullptr;
    }
    for (size_t i = 0; i < sizeof(g_ciphers) / sizeof(g_ciphers[0]); i++) {
        if (strcasecmp(g_ciphers[i].name, method) == 0) {
            return &g_ciphers[i];
        }
    }
    return nullptr;
}

const char *ss_crypto_err_str(ss_crypto_err_t code) {
    switch (code) {
    case SS_CRYPTO_OK:        return "ok";
    case SS_CRYPTO_AUTH_FAIL: return "AEAD authentication failed";
    case SS_CRYPTO_REPLAY:    return "salt/packet replay detected";
    case SS_CRYPTO_BAD_LEN:   return "invalid chunk length";
    case SS_CRYPTO_BAD_HDR:   return "invalid SIP022 header";
    case SS_CRYPTO_BAD_TIME:  return "timestamp outside +-30s window";
    case SS_CRYPTO_ERR:       [[fallthrough]];
    default:                  return "crypto error";
    }
}

bool ss_evp_bytes_to_key(const uint8_t *password, size_t pw_len,
                         uint8_t *key, size_t key_len) {
    if (password == nullptr || key == nullptr || key_len == 0) {
        return false;
    }

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (ctx == nullptr) {
        return false;
    }

    uint8_t md[16] = {};
    unsigned int md_len = 0;
    size_t offset = 0;
    bool first = true;

    while (offset < key_len) {
        if (EVP_DigestInit_ex(ctx, EVP_md5(), nullptr) != 1) {
            goto fail;
        }
        if (!first && EVP_DigestUpdate(ctx, md, md_len) != 1) {
            goto fail;
        }
        if (EVP_DigestUpdate(ctx, password, pw_len) != 1 ||
            EVP_DigestFinal_ex(ctx, md, &md_len) != 1) {
            goto fail;
        }
        size_t take = key_len - offset;
        if (take > md_len) {
            take = md_len;
        }
        memcpy(key + offset, md, take);
        offset += take;
        first = false;
    }

    OPENSSL_cleanse(md, sizeof(md));
    EVP_MD_CTX_free(ctx);
    return true;

fail:
    OPENSSL_cleanse(md, sizeof(md));
    EVP_MD_CTX_free(ctx);
    return false;
}

bool ss_hkdf_sha1(const uint8_t *salt, size_t salt_len,
                  const uint8_t *ikm, size_t ikm_len,
                  const uint8_t *info, size_t info_len,
                  uint8_t *okm, size_t okm_len) {
    static constexpr size_t HASH_LEN = 20;
    if (ikm == nullptr || okm == nullptr || okm_len == 0 ||
        okm_len > 255 * HASH_LEN || info_len > 256) {
        return false;
    }

    uint8_t zero_salt[HASH_LEN] = {};
    if (salt == nullptr || salt_len == 0) {
        salt = zero_salt;
        salt_len = sizeof(zero_salt);
    }

    uint8_t prk[HASH_LEN] = {};
    unsigned int prk_len = 0;
    if (HMAC(EVP_sha1(), salt, (int)salt_len, ikm, ikm_len, prk, &prk_len) == nullptr ||
        prk_len != HASH_LEN) {
        OPENSSL_cleanse(prk, sizeof(prk));
        return false;
    }

    uint8_t t[HASH_LEN] = {};
    size_t t_len = 0;
    uint8_t msg[HASH_LEN + 256 + 1] = {};
    size_t offset = 0;
    uint8_t counter = 1;

    while (offset < okm_len) {
        size_t msg_len = 0;
        if (t_len > 0) {
            memcpy(msg, t, t_len);
            msg_len += t_len;
        }
        if (info != nullptr && info_len > 0) {
            memcpy(msg + msg_len, info, info_len);
            msg_len += info_len;
        }
        msg[msg_len++] = counter++;

        unsigned int out_len = 0;
        if (HMAC(EVP_sha1(), prk, (int)prk_len, msg, msg_len, t, &out_len) == nullptr ||
            out_len != HASH_LEN) {
            OPENSSL_cleanse(prk, sizeof(prk));
            OPENSSL_cleanse(t, sizeof(t));
            OPENSSL_cleanse(msg, sizeof(msg));
            return false;
        }
        t_len = out_len;

        size_t take = okm_len - offset;
        if (take > t_len) {
            take = t_len;
        }
        memcpy(okm + offset, t, take);
        offset += take;
    }

    OPENSSL_cleanse(prk, sizeof(prk));
    OPENSSL_cleanse(t, sizeof(t));
    OPENSSL_cleanse(msg, sizeof(msg));
    return true;
}

bool ss_aes_ecb_block(const uint8_t *key, size_t key_len,
                      const uint8_t in[static 16],
                      uint8_t out[static 16], bool encrypt) {
    const EVP_CIPHER *evp = nullptr;
    if (key_len == 16) {
        evp = EVP_aes_128_ecb();
    } else if (key_len == 32) {
        evp = EVP_aes_256_ecb();
    } else {
        return false;
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (ctx == nullptr) {
        return false;
    }

    bool ok = false;
    int outl = 0, finl = 0;
    if (encrypt) {
        ok = EVP_EncryptInit_ex(ctx, evp, nullptr, key, nullptr) == 1 &&
             EVP_CIPHER_CTX_set_padding(ctx, 0) == 1 &&
             EVP_EncryptUpdate(ctx, out, &outl, in, 16) == 1 &&
             EVP_EncryptFinal_ex(ctx, out + outl, &finl) == 1 &&
             (outl + finl == 16);
    } else {
        ok = EVP_DecryptInit_ex(ctx, evp, nullptr, key, nullptr) == 1 &&
             EVP_CIPHER_CTX_set_padding(ctx, 0) == 1 &&
             EVP_DecryptUpdate(ctx, out, &outl, in, 16) == 1 &&
             EVP_DecryptFinal_ex(ctx, out + outl, &finl) == 1 &&
             (outl + finl == 16);
    }

    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

static void derive_2022_session_subkey(const uint8_t *psk, size_t psk_len,
                                       const uint8_t *salt, size_t salt_len,
                                       uint8_t *out, size_t out_len) {
    uint8_t km[SS_AEAD_MAX_KEY_LEN + SS_AEAD_MAX_SALT_LEN] = {};
    memcpy(km, psk, psk_len);
    memcpy(km + psk_len, salt, salt_len);
    ss_blake3_derive_key(SS2022_SESSION_SUBKEY_CTX, km, psk_len + salt_len, out, out_len);
    OPENSSL_cleanse(km, sizeof(km));
}

bool ss_crypto_init(ss_crypto_t *c, const char *method, const char *password) {
    if (c == nullptr || method == nullptr || password == nullptr || password[0] == '\0') {
        return false;
    }
    *c = (ss_crypto_t){};
    c->info = ss_cipher_find(method);
    if (c->info == nullptr) {
        return false;
    }

    if (!c->info->is_aead2022) {
        return ss_evp_bytes_to_key((const uint8_t *)password, strlen(password),
                                   c->master_key, c->info->key_len);
    }

    /* SIP022: single Base64-encoded raw PSK matching exact key_len (no SIP023 colon chains) */
    size_t dec_len = 0;
    if (!ss_base64_decode(password, strlen(password),
                          c->master_key, sizeof(c->master_key), &dec_len) ||
        dec_len != c->info->key_len) {
        ss_crypto_clear(c);
        return false;
    }
    return true;
}

void ss_crypto_clear(ss_crypto_t *c) {
    if (c == nullptr) {
        return;
    }
    OPENSSL_cleanse(c->master_key, sizeof(c->master_key));
    *c = (ss_crypto_t){};
}

[[nodiscard]] static bool nonce_increment(uint8_t nonce[static SS_AEAD_NONCE_LEN]) {
    uint16_t carry = 1;
    for (size_t i = 0; i < SS_AEAD_NONCE_LEN; i++) {
        carry += nonce[i];
        nonce[i] = (uint8_t)(carry & 0xFFU);
        carry >>= 8;
    }
    return carry == 0;
}

[[nodiscard]] static bool aead_ctx_init_key(EVP_CIPHER_CTX *ctx,
                                            const ss_cipher_info_t *info,
                                            const uint8_t *subkey,
                                            bool encrypt) {
    const EVP_CIPHER *evp = info->evp_fn();
    if (encrypt) {
        return EVP_EncryptInit_ex(ctx, evp, nullptr, nullptr, nullptr) == 1 &&
               EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, (int)info->nonce_len, nullptr) == 1 &&
               EVP_EncryptInit_ex(ctx, nullptr, nullptr, subkey, nullptr) == 1;
    }
    return EVP_DecryptInit_ex(ctx, evp, nullptr, nullptr, nullptr) == 1 &&
           EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, (int)info->nonce_len, nullptr) == 1 &&
           EVP_DecryptInit_ex(ctx, nullptr, nullptr, subkey, nullptr) == 1;
}

[[nodiscard]] static bool aead_seal(EVP_CIPHER_CTX *ctx, const uint8_t *nonce,
                                    const uint8_t *plain, size_t plain_len,
                                    uint8_t *cipher_out, uint8_t *tag_out) {
    int outl = 0, finl = 0;
    if (EVP_EncryptInit_ex(ctx, nullptr, nullptr, nullptr, nonce) != 1) {
        return false;
    }
    if (plain_len > 0 && EVP_EncryptUpdate(ctx, cipher_out, &outl, plain, (int)plain_len) != 1) {
        return false;
    }
    if (EVP_EncryptFinal_ex(ctx, cipher_out + outl, &finl) != 1 ||
        (size_t)(outl + finl) != plain_len) {
        return false;
    }
    return EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, (int)SS_AEAD_TAG_LEN, tag_out) == 1;
}

[[nodiscard]] static bool aead_open(EVP_CIPHER_CTX *ctx, const uint8_t *nonce,
                                    const uint8_t *cipher_in, size_t cipher_len,
                                    const uint8_t *tag_in, uint8_t *plain_out) {
    int outl = 0, finl = 0;
    if (EVP_DecryptInit_ex(ctx, nullptr, nullptr, nullptr, nonce) != 1) {
        return false;
    }
    if (cipher_len > 0 && EVP_DecryptUpdate(ctx, plain_out, &outl, cipher_in, (int)cipher_len) != 1) {
        return false;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, (int)SS_AEAD_TAG_LEN, (void *)tag_in) != 1 ||
        EVP_DecryptFinal_ex(ctx, plain_out + outl, &finl) != 1 ||
        (size_t)(outl + finl) != cipher_len) {
        if (cipher_len > 0) {
            memset(plain_out, 0, cipher_len);
        }
        return false;
    }
    return true;
}

bool ss_aead_stream_init(ss_aead_stream_t *s, const ss_crypto_t *crypto) {
    if (s == nullptr || crypto == nullptr || crypto->info == nullptr) {
        return false;
    }
    *s = (ss_aead_stream_t){
        .crypto = crypto,
        .enc_ctx = EVP_CIPHER_CTX_new(),
        .dec_ctx = EVP_CIPHER_CTX_new(),
        .dec_state = SS_DEC_WAIT_SALT,
    };
    if (s->enc_ctx == nullptr || s->dec_ctx == nullptr) {
        ss_aead_stream_free(s);
        return false;
    }
    return true;
}

void ss_aead_stream_free(ss_aead_stream_t *s) {
    if (s == nullptr) {
        return;
    }
    if (s->enc_ctx != nullptr) {
        EVP_CIPHER_CTX_free(s->enc_ctx);
        s->enc_ctx = nullptr;
    }
    if (s->dec_ctx != nullptr) {
        EVP_CIPHER_CTX_free(s->dec_ctx);
        s->dec_ctx = nullptr;
    }
    OPENSSL_cleanse(s->enc_nonce, sizeof(s->enc_nonce));
    OPENSSL_cleanse(s->dec_nonce, sizeof(s->dec_nonce));
    OPENSSL_cleanse(s->dec_salt, sizeof(s->dec_salt));
}

ss_crypto_err_t ss_aead_stream_encrypt(ss_aead_stream_t *s,
                                       const uint8_t *plain, size_t plain_len,
                                       ss_buf_t *out_cipher) {
    if (s == nullptr || out_cipher == nullptr) {
        return SS_CRYPTO_ERR;
    }
    if (plain_len == 0) {
        return SS_CRYPTO_OK;
    }
    if (plain == nullptr) {
        return SS_CRYPTO_ERR;
    }

    const ss_cipher_info_t *info = s->crypto->info;
    size_t offset = 0;

    if (!s->enc_initialized) {
        uint8_t salt[SS_AEAD_MAX_SALT_LEN] = {};
        uint8_t subkey[SS_AEAD_MAX_KEY_LEN] = {};

        if (RAND_bytes(salt, (int)info->salt_len) != 1) {
            return SS_CRYPTO_ERR;
        }

        if (info->is_aead2022) {
            if (!s->salt_verified) {
                return SS_CRYPTO_ERR;
            }
            derive_2022_session_subkey(s->crypto->master_key, info->key_len,
                                       salt, info->salt_len,
                                       subkey, info->key_len);
        } else if (!ss_hkdf_sha1(salt, info->salt_len,
                                 s->crypto->master_key, info->key_len,
                                 SS_SUBKEY_INFO, SS_SUBKEY_INFO_LEN,
                                 subkey, info->key_len)) {
            OPENSSL_cleanse(subkey, sizeof(subkey));
            return SS_CRYPTO_ERR;
        }

        bool init_ok = aead_ctx_init_key(s->enc_ctx, info, subkey, true);
        OPENSSL_cleanse(subkey, sizeof(subkey));
        if (!init_ok) {
            return SS_CRYPTO_ERR;
        }
        memset(s->enc_nonce, 0, sizeof(s->enc_nonce));

        if (!ss_buf_append(out_cipher, salt, info->salt_len)) {
            return SS_CRYPTO_ERR;
        }
        s->enc_initialized = true;

        /*
         * SIP022 TCP response fixed-length header doubles as the first chunk length:
         * [type=1 (1B)][timestamp (8B)][request_salt (salt_len)][first_chunk_len (2B)] + 16B tag
         * followed immediately by first_chunk_payload + 16B tag.
         */
        if (info->is_aead2022) {
            size_t first_len = (plain_len > info->max_chunk_len) ? info->max_chunk_len : plain_len;
            size_t hdr_len = 1 + 8 + info->salt_len + 2;
            uint8_t hdr[1 + 8 + SS_AEAD_MAX_SALT_LEN + 2] = {};
            hdr[0] = SS2022_TYPE_SERVER;
            write_u64be(hdr + 1, (uint64_t)time(nullptr));
            memcpy(hdr + 9, s->dec_salt, info->salt_len);
            write_u16be(hdr + 9 + info->salt_len, (uint16_t)first_len);

            size_t wire_len = hdr_len + info->tag_len + first_len + info->tag_len;
            if (!ss_buf_reserve(out_cipher, wire_len)) {
                return SS_CRYPTO_ERR;
            }
            uint8_t *dst = ss_buf_write_ptr(out_cipher);

            if (!aead_seal(s->enc_ctx, s->enc_nonce, hdr, hdr_len, dst, dst + hdr_len) ||
                !nonce_increment(s->enc_nonce)) {
                return SS_CRYPTO_ERR;
            }

            uint8_t *p_dst = dst + hdr_len + info->tag_len;
            if (!aead_seal(s->enc_ctx, s->enc_nonce, plain, first_len, p_dst, p_dst + first_len) ||
                !nonce_increment(s->enc_nonce)) {
                return SS_CRYPTO_ERR;
            }

            ss_buf_commit(out_cipher, wire_len);
            offset = first_len;
        }
    }

    while (offset < plain_len) {
        size_t chunk_len = plain_len - offset;
        if (chunk_len > info->max_chunk_len) {
            chunk_len = info->max_chunk_len;
        }

        size_t wire_len = 2 + info->tag_len + chunk_len + info->tag_len;
        if (!ss_buf_reserve(out_cipher, wire_len)) {
            return SS_CRYPTO_ERR;
        }

        uint8_t *dst = ss_buf_write_ptr(out_cipher);
        uint8_t len_be[2] = {};
        write_u16be(len_be, (uint16_t)chunk_len);

        if (!aead_seal(s->enc_ctx, s->enc_nonce, len_be, 2, dst, dst + 2) ||
            !nonce_increment(s->enc_nonce)) {
            return SS_CRYPTO_ERR;
        }

        uint8_t *p_dst = dst + 2 + info->tag_len;
        if (!aead_seal(s->enc_ctx, s->enc_nonce, plain + offset, chunk_len,
                       p_dst, p_dst + chunk_len) ||
            !nonce_increment(s->enc_nonce)) {
            return SS_CRYPTO_ERR;
        }

        ss_buf_commit(out_cipher, wire_len);
        offset += chunk_len;
    }

    return SS_CRYPTO_OK;
}

ss_crypto_err_t ss_aead_stream_decrypt(ss_aead_stream_t *s,
                                       ss_buf_t *in_cipher,
                                       ss_buf_t *out_plain,
                                       ss_replay_filter_t *replay) {
    if (s == nullptr || in_cipher == nullptr || out_plain == nullptr) {
        return SS_CRYPTO_ERR;
    }

    const ss_cipher_info_t *info = s->crypto->info;

    for (;;) {
        size_t avail = ss_buf_len(in_cipher);
        const uint8_t *src = ss_buf_read_ptr(in_cipher);

        switch (s->dec_state) {
        case SS_DEC_WAIT_SALT: {
            if (avail < info->salt_len) {
                return SS_CRYPTO_OK;
            }
            memcpy(s->dec_salt, src, info->salt_len);
            ss_buf_consume(in_cipher, info->salt_len);

            if (replay != nullptr && ss_replay_check(replay, s->dec_salt, info->salt_len)) {
                return SS_CRYPTO_REPLAY;
            }

            uint8_t subkey[SS_AEAD_MAX_KEY_LEN] = {};
            if (info->is_aead2022) {
                derive_2022_session_subkey(s->crypto->master_key, info->key_len,
                                           s->dec_salt, info->salt_len,
                                           subkey, info->key_len);
            } else if (!ss_hkdf_sha1(s->dec_salt, info->salt_len,
                                     s->crypto->master_key, info->key_len,
                                     SS_SUBKEY_INFO, SS_SUBKEY_INFO_LEN,
                                     subkey, info->key_len)) {
                OPENSSL_cleanse(subkey, sizeof(subkey));
                return SS_CRYPTO_ERR;
            }

            bool ok = aead_ctx_init_key(s->dec_ctx, info, subkey, false);
            OPENSSL_cleanse(subkey, sizeof(subkey));
            if (!ok) {
                return SS_CRYPTO_ERR;
            }
            memset(s->dec_nonce, 0, sizeof(s->dec_nonce));
            s->dec_state = info->is_aead2022 ? SS_DEC_WAIT_2022_FIXED_HDR : SS_DEC_WAIT_LEN;
            break;
        }

        case SS_DEC_WAIT_2022_FIXED_HDR: {
            size_t need = SS2022_REQ_FIXED_HDR_LEN + info->tag_len;
            if (avail < need) {
                return SS_CRYPTO_OK;
            }

            uint8_t fixed[SS2022_REQ_FIXED_HDR_LEN] = {};
            if (!aead_open(s->dec_ctx, s->dec_nonce,
                           src, SS2022_REQ_FIXED_HDR_LEN,
                           src + SS2022_REQ_FIXED_HDR_LEN, fixed)) {
                return SS_CRYPTO_AUTH_FAIL;
            }
            if (!nonce_increment(s->dec_nonce)) {
                return SS_CRYPTO_ERR;
            }
            ss_buf_consume(in_cipher, need);

            if (fixed[0] != SS2022_TYPE_CLIENT) {
                return SS_CRYPTO_BAD_HDR;
            }
            if (!check_timestamp_2022(read_u64be(fixed + 1))) {
                return SS_CRYPTO_BAD_TIME;
            }
            uint16_t var_len = read_u16be(fixed + 9);
            if (var_len < 9) {
                return SS_CRYPTO_BAD_HDR;
            }

            if (!s->salt_verified) {
                if (replay != nullptr && ss_replay_check_and_add(replay, s->dec_salt, info->salt_len)) {
                    return SS_CRYPTO_REPLAY;
                }
                s->salt_verified = true;
            }

            s->expected_len = var_len;
            s->dec_state = SS_DEC_WAIT_2022_VAR_HDR;
            break;
        }

        case SS_DEC_WAIT_2022_VAR_HDR: {
            size_t need = (size_t)s->expected_len + info->tag_len;
            if (avail < need) {
                return SS_CRYPTO_OK;
            }

            uint8_t *var_buf = malloc(s->expected_len);
            if (var_buf == nullptr) {
                return SS_CRYPTO_ERR;
            }
            if (!aead_open(s->dec_ctx, s->dec_nonce,
                           src, s->expected_len,
                           src + s->expected_len, var_buf)) {
                free(var_buf);
                return SS_CRYPTO_AUTH_FAIL;
            }
            if (!nonce_increment(s->dec_nonce)) {
                OPENSSL_cleanse(var_buf, s->expected_len);
                free(var_buf);
                return SS_CRYPTO_ERR;
            }
            ss_buf_consume(in_cipher, need);

            size_t consumed = 0;
            if (ss_addr_parse(var_buf, s->expected_len, &s->target_2022, &consumed) != SS_ADDR_OK ||
                consumed + 2 > s->expected_len) {
                OPENSSL_cleanse(var_buf, s->expected_len);
                free(var_buf);
                return SS_CRYPTO_BAD_HDR;
            }

            uint16_t pad_len = read_u16be(var_buf + consumed);
            if (pad_len > SS2022_MAX_PADDING_LEN ||
                consumed + 2 + (size_t)pad_len > s->expected_len) {
                OPENSSL_cleanse(var_buf, s->expected_len);
                free(var_buf);
                return SS_CRYPTO_BAD_HDR;
            }

            size_t init_offset = consumed + 2 + (size_t)pad_len;
            size_t init_len = s->expected_len - init_offset;
            if (init_len == 0 && pad_len == 0) {
                OPENSSL_cleanse(var_buf, s->expected_len);
                free(var_buf);
                return SS_CRYPTO_BAD_HDR;
            }

            if (init_len > 0 && !ss_buf_append(out_plain, var_buf + init_offset, init_len)) {
                OPENSSL_cleanse(var_buf, s->expected_len);
                free(var_buf);
                return SS_CRYPTO_ERR;
            }

            OPENSSL_cleanse(var_buf, s->expected_len);
            free(var_buf);

            s->has_2022_target = true;
            s->expected_len = 0;
            s->dec_state = SS_DEC_WAIT_LEN;
            break;
        }

        case SS_DEC_WAIT_LEN: {
            size_t need = 2 + info->tag_len;
            if (avail < need) {
                return SS_CRYPTO_OK;
            }

            uint8_t len_be[2] = {};
            if (!aead_open(s->dec_ctx, s->dec_nonce, src, 2, src + 2, len_be)) {
                return SS_CRYPTO_AUTH_FAIL;
            }
            if (!nonce_increment(s->dec_nonce)) {
                return SS_CRYPTO_ERR;
            }
            ss_buf_consume(in_cipher, need);

            uint16_t plen = read_u16be(len_be);
            if (plen == 0 || plen > info->max_chunk_len) {
                return SS_CRYPTO_BAD_LEN;
            }

            if (!s->salt_verified) {
                if (replay != nullptr && ss_replay_check_and_add(replay, s->dec_salt, info->salt_len)) {
                    return SS_CRYPTO_REPLAY;
                }
                s->salt_verified = true;
            }

            s->expected_len = plen;
            s->dec_state = SS_DEC_WAIT_PAYLOAD;
            break;
        }

        case SS_DEC_WAIT_PAYLOAD: {
            size_t need = (size_t)s->expected_len + info->tag_len;
            if (avail < need) {
                return SS_CRYPTO_OK;
            }

            if (!ss_buf_reserve(out_plain, s->expected_len)) {
                return SS_CRYPTO_ERR;
            }
            uint8_t *dst = ss_buf_write_ptr(out_plain);
            if (!aead_open(s->dec_ctx, s->dec_nonce, src, s->expected_len,
                           src + s->expected_len, dst)) {
                return SS_CRYPTO_AUTH_FAIL;
            }
            if (!nonce_increment(s->dec_nonce)) {
                return SS_CRYPTO_ERR;
            }
            ss_buf_commit(out_plain, s->expected_len);
            ss_buf_consume(in_cipher, need);

            s->expected_len = 0;
            s->dec_state = SS_DEC_WAIT_LEN;
            break;
        }
        }
    }
}

/* ---- AEAD-2017 UDP ---- */

ss_crypto_err_t ss_aead_udp_encrypt(const ss_crypto_t *c,
                                    const uint8_t *plain, size_t plain_len,
                                    uint8_t *out_pkt, size_t out_cap, size_t *out_len) {
    if (c == nullptr || c->info == nullptr || plain == nullptr ||
        out_pkt == nullptr || out_len == nullptr) {
        return SS_CRYPTO_ERR;
    }
    const ss_cipher_info_t *info = c->info;
    size_t needed = info->salt_len + plain_len + info->tag_len;
    if (out_cap < needed) {
        return SS_CRYPTO_ERR;
    }

    uint8_t *salt = out_pkt;
    if (RAND_bytes(salt, (int)info->salt_len) != 1) {
        return SS_CRYPTO_ERR;
    }

    uint8_t subkey[SS_AEAD_MAX_KEY_LEN] = {};
    if (!ss_hkdf_sha1(salt, info->salt_len,
                      c->master_key, info->key_len,
                      SS_SUBKEY_INFO, SS_SUBKEY_INFO_LEN,
                      subkey, info->key_len)) {
        OPENSSL_cleanse(subkey, sizeof(subkey));
        return SS_CRYPTO_ERR;
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (ctx == nullptr) {
        OPENSSL_cleanse(subkey, sizeof(subkey));
        return SS_CRYPTO_ERR;
    }

    uint8_t zero_nonce[SS_AEAD_NONCE_LEN] = {};
    ss_crypto_err_t ret = SS_CRYPTO_ERR;
    if (aead_ctx_init_key(ctx, info, subkey, true) &&
        aead_seal(ctx, zero_nonce, plain, plain_len,
                  out_pkt + info->salt_len,
                  out_pkt + info->salt_len + plain_len)) {
        *out_len = needed;
        ret = SS_CRYPTO_OK;
    }

    OPENSSL_cleanse(subkey, sizeof(subkey));
    EVP_CIPHER_CTX_free(ctx);
    return ret;
}

ss_crypto_err_t ss_aead_udp_decrypt(const ss_crypto_t *c,
                                    ss_replay_filter_t *replay,
                                    const uint8_t *pkt, size_t pkt_len,
                                    uint8_t *out_plain, size_t out_cap, size_t *out_len) {
    if (c == nullptr || c->info == nullptr || pkt == nullptr ||
        out_plain == nullptr || out_len == nullptr) {
        return SS_CRYPTO_ERR;
    }
    const ss_cipher_info_t *info = c->info;
    if (pkt_len <= info->salt_len + info->tag_len) {
        return SS_CRYPTO_AUTH_FAIL;
    }

    size_t payload_len = pkt_len - info->salt_len - info->tag_len;
    if (out_cap < payload_len) {
        return SS_CRYPTO_ERR;
    }

    const uint8_t *salt = pkt;
    if (replay != nullptr && ss_replay_check(replay, salt, info->salt_len)) {
        return SS_CRYPTO_REPLAY;
    }

    uint8_t subkey[SS_AEAD_MAX_KEY_LEN] = {};
    if (!ss_hkdf_sha1(salt, info->salt_len,
                      c->master_key, info->key_len,
                      SS_SUBKEY_INFO, SS_SUBKEY_INFO_LEN,
                      subkey, info->key_len)) {
        OPENSSL_cleanse(subkey, sizeof(subkey));
        return SS_CRYPTO_ERR;
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (ctx == nullptr) {
        OPENSSL_cleanse(subkey, sizeof(subkey));
        return SS_CRYPTO_ERR;
    }

    uint8_t zero_nonce[SS_AEAD_NONCE_LEN] = {};
    ss_crypto_err_t ret = SS_CRYPTO_AUTH_FAIL;
    if (aead_ctx_init_key(ctx, info, subkey, false) &&
        aead_open(ctx, zero_nonce,
                  pkt + info->salt_len, payload_len,
                  pkt + info->salt_len + payload_len,
                  out_plain)) {
        if (replay != nullptr && ss_replay_check_and_add(replay, salt, info->salt_len)) {
            memset(out_plain, 0, payload_len);
            ret = SS_CRYPTO_REPLAY;
        } else {
            *out_len = payload_len;
            ret = SS_CRYPTO_OK;
        }
    }

    OPENSSL_cleanse(subkey, sizeof(subkey));
    EVP_CIPHER_CTX_free(ctx);
    return ret;
}

/* ---- SIP022 UDP ---- */

[[nodiscard]] static ss_crypto_err_t parse_2022_udp_client_body(
    const uint8_t *body, size_t body_len,
    ss_udp2022_meta_t *meta_out,
    uint8_t *payload_out, size_t payload_cap,
    size_t *payload_len_out) {
    if (body_len < 11 + 7 || body[0] != SS2022_TYPE_CLIENT) {
        return SS_CRYPTO_BAD_HDR;
    }
    if (!check_timestamp_2022(read_u64be(body + 1))) {
        return SS_CRYPTO_BAD_TIME;
    }
    uint16_t pad_len = read_u16be(body + 9);
    if (pad_len > SS2022_MAX_PADDING_LEN || 11 + (size_t)pad_len >= body_len) {
        return SS_CRYPTO_BAD_HDR;
    }

    size_t addr_off = 11 + (size_t)pad_len;
    size_t consumed = 0;
    if (ss_addr_parse(body + addr_off, body_len - addr_off, &meta_out->target, &consumed) != SS_ADDR_OK) {
        return SS_CRYPTO_BAD_HDR;
    }

    size_t data_off = addr_off + consumed;
    size_t data_len = body_len - data_off;
    if (data_len > payload_cap) {
        return SS_CRYPTO_ERR;
    }
    if (data_len > 0) {
        memcpy(payload_out, body + data_off, data_len);
    }
    *payload_len_out = data_len;
    return SS_CRYPTO_OK;
}

ss_crypto_err_t ss_aead2022_udp_decrypt_client(const ss_crypto_t *c,
                                               const uint8_t *pkt, size_t pkt_len,
                                               ss_udp2022_meta_t *meta_out,
                                               uint8_t *payload_out, size_t payload_cap,
                                               size_t *payload_len_out) {
    if (c == nullptr || c->info == nullptr || !c->info->is_aead2022 ||
        pkt == nullptr || meta_out == nullptr ||
        payload_out == nullptr || payload_len_out == nullptr) {
        return SS_CRYPTO_ERR;
    }
    *meta_out = (ss_udp2022_meta_t){};
    const ss_cipher_info_t *info = c->info;

    if (info->type == SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305) {
        if (pkt_len < SS_XCHACHA20_NONCE_LEN + 16 + 18 + SS_XCHACHA20_TAG_LEN) {
            return SS_CRYPTO_AUTH_FAIL;
        }
        size_t ct_len = pkt_len - SS_XCHACHA20_NONCE_LEN - SS_XCHACHA20_TAG_LEN;
        uint8_t *plain = malloc(ct_len);
        if (plain == nullptr) {
            return SS_CRYPTO_ERR;
        }

        if (!ss_xchacha20_poly1305_open(c->master_key, pkt, nullptr, 0,
                                        pkt + SS_XCHACHA20_NONCE_LEN, ct_len,
                                        pkt + SS_XCHACHA20_NONCE_LEN + ct_len,
                                        plain)) {
            free(plain);
            return SS_CRYPTO_AUTH_FAIL;
        }

        memcpy(meta_out->client_session_id, plain, 8);
        meta_out->packet_id = read_u64be(plain + 8);

        ss_crypto_err_t rc = parse_2022_udp_client_body(plain + 16, ct_len - 16,
                                                        meta_out, payload_out, payload_cap,
                                                        payload_len_out);
        OPENSSL_cleanse(plain, ct_len);
        free(plain);
        return rc;
    }

    /* AES-GCM SIP022 UDP: [AES_ECB(PSK, session_id || packet_id) (16B)][AEAD body + tag (16B)] */
    if (pkt_len < 16 + 18 + info->tag_len) {
        return SS_CRYPTO_AUTH_FAIL;
    }

    uint8_t sep_hdr[16] = {};
    if (!ss_aes_ecb_block(c->master_key, info->key_len, pkt, sep_hdr, false)) {
        return SS_CRYPTO_ERR;
    }
    memcpy(meta_out->client_session_id, sep_hdr, 8);
    meta_out->packet_id = read_u64be(sep_hdr + 8);

    uint8_t subkey[SS_AEAD_MAX_KEY_LEN] = {};
    derive_2022_session_subkey(c->master_key, info->key_len,
                               meta_out->client_session_id, 8,
                               subkey, info->key_len);

    size_t ct_len = pkt_len - 16 - info->tag_len;
    uint8_t *body = malloc(ct_len);
    if (body == nullptr) {
        OPENSSL_cleanse(subkey, sizeof(subkey));
        return SS_CRYPTO_ERR;
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    bool dec_ok = ctx != nullptr &&
                  aead_ctx_init_key(ctx, info, subkey, false) &&
                  aead_open(ctx, sep_hdr + 4,
                            pkt + 16, ct_len,
                            pkt + 16 + ct_len, body);
    if (ctx != nullptr) {
        EVP_CIPHER_CTX_free(ctx);
    }
    OPENSSL_cleanse(subkey, sizeof(subkey));

    if (!dec_ok) {
        free(body);
        return SS_CRYPTO_AUTH_FAIL;
    }

    ss_crypto_err_t rc = parse_2022_udp_client_body(body, ct_len, meta_out,
                                                    payload_out, payload_cap, payload_len_out);
    OPENSSL_cleanse(body, ct_len);
    free(body);
    return rc;
}

ss_crypto_err_t ss_aead2022_udp_encrypt_server(const ss_crypto_t *c,
                                               const uint8_t server_session_id[static 8],
                                               uint64_t server_packet_id,
                                               const uint8_t client_session_id[static 8],
                                               const ss_addr_t *src_addr,
                                               const uint8_t *payload, size_t payload_len,
                                               uint8_t *out_pkt, size_t out_cap,
                                               size_t *out_len) {
    if (c == nullptr || c->info == nullptr || !c->info->is_aead2022 ||
        src_addr == nullptr || out_pkt == nullptr || out_len == nullptr) {
        return SS_CRYPTO_ERR;
    }
    const ss_cipher_info_t *info = c->info;

    uint8_t addr_buf[SS_ADDR_MAX_HEADER_LEN] = {};
    size_t addr_len = 0;
    if (!ss_addr_serialize(src_addr, addr_buf, sizeof(addr_buf), &addr_len)) {
        return SS_CRYPTO_ERR;
    }

    uint16_t pad_len = (payload_len == 0) ? 16 : 0;

    if (info->type == SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305) {
        size_t body_len = 8 + 8 + 1 + 8 + 8 + 2 + pad_len + addr_len + payload_len;
        size_t total_len = SS_XCHACHA20_NONCE_LEN + body_len + SS_XCHACHA20_TAG_LEN;
        if (out_cap < total_len || RAND_bytes(out_pkt, (int)SS_XCHACHA20_NONCE_LEN) != 1) {
            return SS_CRYPTO_ERR;
        }

        uint8_t *body = malloc(body_len);
        if (body == nullptr) {
            return SS_CRYPTO_ERR;
        }

        size_t pos = 0;
        memcpy(body + pos, server_session_id, 8); pos += 8;
        write_u64be(body + pos, server_packet_id); pos += 8;
        body[pos++] = SS2022_TYPE_SERVER;
        write_u64be(body + pos, (uint64_t)time(nullptr)); pos += 8;
        memcpy(body + pos, client_session_id, 8); pos += 8;
        write_u16be(body + pos, pad_len); pos += 2;
        if (pad_len > 0) {
            if (RAND_bytes(body + pos, pad_len) != 1) {
                memset(body + pos, 0, pad_len);
            }
            pos += pad_len;
        }
        memcpy(body + pos, addr_buf, addr_len); pos += addr_len;
        if (payload_len > 0) {
            memcpy(body + pos, payload, payload_len);
            pos += payload_len;
        }

        bool ok = ss_xchacha20_poly1305_seal(c->master_key, out_pkt, nullptr, 0,
                                             body, pos,
                                             out_pkt + SS_XCHACHA20_NONCE_LEN,
                                             out_pkt + SS_XCHACHA20_NONCE_LEN + pos);
        OPENSSL_cleanse(body, body_len);
        free(body);
        if (!ok) {
            return SS_CRYPTO_ERR;
        }
        *out_len = total_len;
        return SS_CRYPTO_OK;
    }

    size_t body_len = 1 + 8 + 8 + 2 + pad_len + addr_len + payload_len;
    size_t total_len = 16 + body_len + info->tag_len;
    if (out_cap < total_len) {
        return SS_CRYPTO_ERR;
    }

    uint8_t sep_hdr[16] = {};
    memcpy(sep_hdr, server_session_id, 8);
    write_u64be(sep_hdr + 8, server_packet_id);
    if (!ss_aes_ecb_block(c->master_key, info->key_len, sep_hdr, out_pkt, true)) {
        return SS_CRYPTO_ERR;
    }

    uint8_t subkey[SS_AEAD_MAX_KEY_LEN] = {};
    derive_2022_session_subkey(c->master_key, info->key_len,
                               server_session_id, 8,
                               subkey, info->key_len);

    uint8_t *body = malloc(body_len);
    if (body == nullptr) {
        OPENSSL_cleanse(subkey, sizeof(subkey));
        return SS_CRYPTO_ERR;
    }

    size_t pos = 0;
    body[pos++] = SS2022_TYPE_SERVER;
    write_u64be(body + pos, (uint64_t)time(nullptr)); pos += 8;
    memcpy(body + pos, client_session_id, 8); pos += 8;
    write_u16be(body + pos, pad_len); pos += 2;
    if (pad_len > 0) {
        if (RAND_bytes(body + pos, pad_len) != 1) {
            memset(body + pos, 0, pad_len);
        }
        pos += pad_len;
    }
    memcpy(body + pos, addr_buf, addr_len); pos += addr_len;
    if (payload_len > 0) {
        memcpy(body + pos, payload, payload_len);
        pos += payload_len;
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    ss_crypto_err_t ret = SS_CRYPTO_ERR;
    if (ctx != nullptr &&
        aead_ctx_init_key(ctx, info, subkey, true) &&
        aead_seal(ctx, sep_hdr + 4, body, pos,
                  out_pkt + 16, out_pkt + 16 + pos)) {
        *out_len = total_len;
        ret = SS_CRYPTO_OK;
    }

    if (ctx != nullptr) {
        EVP_CIPHER_CTX_free(ctx);
    }
    OPENSSL_cleanse(subkey, sizeof(subkey));
    OPENSSL_cleanse(body, body_len);
    free(body);
    return ret;
}

/* ---- Client-side TCP AEAD stream (AEAD-2017 & SIP022) ---- */

bool ss_client_stream_init(ss_client_stream_t *s, const ss_crypto_t *crypto) {
    if (s == nullptr || crypto == nullptr || crypto->info == nullptr) {
        return false;
    }
    *s = (ss_client_stream_t){
        .crypto = crypto,
        .enc_ctx = EVP_CIPHER_CTX_new(),
        .dec_ctx = EVP_CIPHER_CTX_new(),
        .dec_state = SS_CDEC_WAIT_SALT,
    };
    if (s->enc_ctx == nullptr || s->dec_ctx == nullptr) {
        ss_client_stream_free(s);
        return false;
    }
    return true;
}

void ss_client_stream_free(ss_client_stream_t *s) {
    if (s == nullptr) {
        return;
    }
    if (s->enc_ctx != nullptr) {
        EVP_CIPHER_CTX_free(s->enc_ctx);
        s->enc_ctx = nullptr;
    }
    if (s->dec_ctx != nullptr) {
        EVP_CIPHER_CTX_free(s->dec_ctx);
        s->dec_ctx = nullptr;
    }
    OPENSSL_cleanse(s->enc_nonce, sizeof(s->enc_nonce));
    OPENSSL_cleanse(s->dec_nonce, sizeof(s->dec_nonce));
    OPENSSL_cleanse(s->req_salt, sizeof(s->req_salt));
    OPENSSL_cleanse(s->resp_salt, sizeof(s->resp_salt));
}

ss_crypto_err_t ss_client_stream_encrypt(ss_client_stream_t *s,
                                         const uint8_t *plain,
                                         size_t plain_len,
                                         ss_buf_t *out_cipher) {
    if (s == nullptr || out_cipher == nullptr || !s->enc_initialized) {
        return SS_CRYPTO_ERR;
    }
    if (plain_len == 0) {
        return SS_CRYPTO_OK;
    }
    if (plain == nullptr) {
        return SS_CRYPTO_ERR;
    }

    const ss_cipher_info_t *info = s->crypto->info;
    size_t offset = 0;

    while (offset < plain_len) {
        size_t chunk_len = plain_len - offset;
        if (chunk_len > info->max_chunk_len) {
            chunk_len = info->max_chunk_len;
        }

        size_t wire_len = 2 + info->tag_len + chunk_len + info->tag_len;
        if (!ss_buf_reserve(out_cipher, wire_len)) {
            return SS_CRYPTO_ERR;
        }

        uint8_t *dst = ss_buf_write_ptr(out_cipher);
        uint8_t len_be[2] = {};
        write_u16be(len_be, (uint16_t)chunk_len);

        if (!aead_seal(s->enc_ctx, s->enc_nonce, len_be, 2, dst, dst + 2) ||
            !nonce_increment(s->enc_nonce)) {
            return SS_CRYPTO_ERR;
        }

        uint8_t *p_dst = dst + 2 + info->tag_len;
        if (!aead_seal(s->enc_ctx, s->enc_nonce, plain + offset, chunk_len,
                       p_dst, p_dst + chunk_len) ||
            !nonce_increment(s->enc_nonce)) {
            return SS_CRYPTO_ERR;
        }

        ss_buf_commit(out_cipher, wire_len);
        offset += chunk_len;
    }

    return SS_CRYPTO_OK;
}

ss_crypto_err_t ss_client_stream_encrypt_init(ss_client_stream_t *s,
                                              const ss_addr_t *target,
                                              const uint8_t *initial_plain,
                                              size_t initial_len,
                                              ss_buf_t *out_cipher) {
    if (s == nullptr || target == nullptr || out_cipher == nullptr || s->enc_initialized) {
        return SS_CRYPTO_ERR;
    }
    if (initial_len > 0 && initial_plain == nullptr) {
        return SS_CRYPTO_ERR;
    }

    const ss_cipher_info_t *info = s->crypto->info;
    uint8_t addr_buf[SS_ADDR_MAX_HEADER_LEN] = {};
    size_t addr_len = 0;
    if (!ss_addr_serialize(target, addr_buf, sizeof(addr_buf), &addr_len)) {
        return SS_CRYPTO_ERR;
    }

    if (RAND_bytes(s->req_salt, (int)info->salt_len) != 1) {
        return SS_CRYPTO_ERR;
    }

    uint8_t subkey[SS_AEAD_MAX_KEY_LEN] = {};
    if (info->is_aead2022) {
        derive_2022_session_subkey(s->crypto->master_key, info->key_len,
                                   s->req_salt, info->salt_len,
                                   subkey, info->key_len);
    } else if (!ss_hkdf_sha1(s->req_salt, info->salt_len,
                             s->crypto->master_key, info->key_len,
                             SS_SUBKEY_INFO, SS_SUBKEY_INFO_LEN,
                             subkey, info->key_len)) {
        OPENSSL_cleanse(subkey, sizeof(subkey));
        return SS_CRYPTO_ERR;
    }

    bool init_ok = aead_ctx_init_key(s->enc_ctx, info, subkey, true);
    OPENSSL_cleanse(subkey, sizeof(subkey));
    if (!init_ok) {
        return SS_CRYPTO_ERR;
    }
    memset(s->enc_nonce, 0, sizeof(s->enc_nonce));

    if (!ss_buf_append(out_cipher, s->req_salt, info->salt_len)) {
        return SS_CRYPTO_ERR;
    }
    s->enc_initialized = true;

    if (!info->is_aead2022) {
        /* AEAD-2017: coalesce SOCKS5 target header + first chunk of initial payload */
        size_t max_first = info->max_chunk_len - addr_len;
        size_t take_init = (initial_len > max_first) ? max_first : initial_len;
        uint8_t *first_chunk = malloc(addr_len + take_init);
        if (first_chunk == nullptr) {
            return SS_CRYPTO_ERR;
        }
        memcpy(first_chunk, addr_buf, addr_len);
        if (take_init > 0) {
            memcpy(first_chunk + addr_len, initial_plain, take_init);
        }
        ss_crypto_err_t rc = ss_client_stream_encrypt(s, first_chunk, addr_len + take_init, out_cipher);
        OPENSSL_cleanse(first_chunk, addr_len + take_init);
        free(first_chunk);
        if (rc != SS_CRYPTO_OK) {
            return rc;
        }
        if (take_init < initial_len) {
            return ss_client_stream_encrypt(s, initial_plain + take_init, initial_len - take_init, out_cipher);
        }
        return SS_CRYPTO_OK;
    }

    /* SIP022: fixed header (11B + 16B tag) + variable header ([addr][pad_len][pad][init] + 16B tag) */
    uint8_t rbyte = 0;
    if (RAND_bytes(&rbyte, 1) != 1) {
        rbyte = 32;
    }
    uint16_t pad_len = 0;
    if (initial_len == 0) {
        pad_len = (uint16_t)(16U + (rbyte % 113U)); /* 16..128 bytes when no initial payload */
    } else if (initial_len < SS2022_MAX_PADDING_LEN) {
        pad_len = (uint16_t)(16U + (rbyte % 65U));  /* 16..80 bytes for small initial payloads */
    }

    size_t hdr_overhead = addr_len + 2 + (size_t)pad_len;
    size_t max_init = 0xFFFFU - hdr_overhead;
    size_t take_init = (initial_len > max_init) ? max_init : initial_len;
    size_t var_len = hdr_overhead + take_init;

    uint8_t fixed[SS2022_REQ_FIXED_HDR_LEN] = {};
    fixed[0] = SS2022_TYPE_CLIENT;
    write_u64be(fixed + 1, (uint64_t)time(nullptr));
    write_u16be(fixed + 9, (uint16_t)var_len);

    uint8_t *var_buf = malloc(var_len);
    if (var_buf == nullptr) {
        return SS_CRYPTO_ERR;
    }
    size_t pos = 0;
    memcpy(var_buf + pos, addr_buf, addr_len); pos += addr_len;
    write_u16be(var_buf + pos, pad_len); pos += 2;
    if (pad_len > 0) {
        if (RAND_bytes(var_buf + pos, pad_len) != 1) {
            memset(var_buf + pos, 0, pad_len);
        }
        pos += pad_len;
    }
    if (take_init > 0) {
        memcpy(var_buf + pos, initial_plain, take_init);
        pos += take_init;
    }

    size_t wire_len = SS2022_REQ_FIXED_HDR_LEN + info->tag_len + var_len + info->tag_len;
    if (!ss_buf_reserve(out_cipher, wire_len)) {
        OPENSSL_cleanse(var_buf, var_len);
        free(var_buf);
        return SS_CRYPTO_ERR;
    }

    uint8_t *dst = ss_buf_write_ptr(out_cipher);
    bool sealed = aead_seal(s->enc_ctx, s->enc_nonce, fixed, SS2022_REQ_FIXED_HDR_LEN,
                            dst, dst + SS2022_REQ_FIXED_HDR_LEN) &&
                  nonce_increment(s->enc_nonce);
    if (sealed) {
        uint8_t *v_dst = dst + SS2022_REQ_FIXED_HDR_LEN + info->tag_len;
        sealed = aead_seal(s->enc_ctx, s->enc_nonce, var_buf, var_len,
                           v_dst, v_dst + var_len) &&
                 nonce_increment(s->enc_nonce);
    }

    OPENSSL_cleanse(var_buf, var_len);
    free(var_buf);
    if (!sealed) {
        return SS_CRYPTO_ERR;
    }

    ss_buf_commit(out_cipher, wire_len);

    if (take_init < initial_len) {
        return ss_client_stream_encrypt(s, initial_plain + take_init, initial_len - take_init, out_cipher);
    }
    return SS_CRYPTO_OK;
}

ss_crypto_err_t ss_client_stream_decrypt(ss_client_stream_t *s,
                                         ss_buf_t *in_cipher,
                                         ss_buf_t *out_plain,
                                         ss_replay_filter_t *replay) {
    if (s == nullptr || in_cipher == nullptr || out_plain == nullptr) {
        return SS_CRYPTO_ERR;
    }

    const ss_cipher_info_t *info = s->crypto->info;

    for (;;) {
        size_t avail = ss_buf_len(in_cipher);
        const uint8_t *src = ss_buf_read_ptr(in_cipher);

        switch (s->dec_state) {
        case SS_CDEC_WAIT_SALT: {
            if (avail < info->salt_len) {
                return SS_CRYPTO_OK;
            }
            memcpy(s->resp_salt, src, info->salt_len);
            ss_buf_consume(in_cipher, info->salt_len);

            if (replay != nullptr && ss_replay_check(replay, s->resp_salt, info->salt_len)) {
                return SS_CRYPTO_REPLAY;
            }

            uint8_t subkey[SS_AEAD_MAX_KEY_LEN] = {};
            if (info->is_aead2022) {
                derive_2022_session_subkey(s->crypto->master_key, info->key_len,
                                           s->resp_salt, info->salt_len,
                                           subkey, info->key_len);
            } else if (!ss_hkdf_sha1(s->resp_salt, info->salt_len,
                                     s->crypto->master_key, info->key_len,
                                     SS_SUBKEY_INFO, SS_SUBKEY_INFO_LEN,
                                     subkey, info->key_len)) {
                OPENSSL_cleanse(subkey, sizeof(subkey));
                return SS_CRYPTO_ERR;
            }

            bool ok = aead_ctx_init_key(s->dec_ctx, info, subkey, false);
            OPENSSL_cleanse(subkey, sizeof(subkey));
            if (!ok) {
                return SS_CRYPTO_ERR;
            }
            memset(s->dec_nonce, 0, sizeof(s->dec_nonce));
            s->dec_state = info->is_aead2022 ? SS_CDEC_WAIT_2022_RESP_HDR : SS_CDEC_WAIT_LEN;
            break;
        }

        case SS_CDEC_WAIT_2022_RESP_HDR: {
            if (!s->enc_initialized) {
                return SS_CRYPTO_ERR;
            }
            size_t hdr_len = 1 + 8 + info->salt_len + 2;
            size_t need = hdr_len + info->tag_len;
            if (avail < need) {
                return SS_CRYPTO_OK;
            }

            uint8_t hdr[1 + 8 + SS_AEAD_MAX_SALT_LEN + 2] = {};
            if (!aead_open(s->dec_ctx, s->dec_nonce, src, hdr_len, src + hdr_len, hdr)) {
                return SS_CRYPTO_AUTH_FAIL;
            }
            if (!nonce_increment(s->dec_nonce)) {
                return SS_CRYPTO_ERR;
            }
            ss_buf_consume(in_cipher, need);

            if (hdr[0] != SS2022_TYPE_SERVER) {
                return SS_CRYPTO_BAD_HDR;
            }
            if (!check_timestamp_2022(read_u64be(hdr + 1))) {
                return SS_CRYPTO_BAD_TIME;
            }
            if (CRYPTO_memcmp(hdr + 9, s->req_salt, info->salt_len) != 0) {
                return SS_CRYPTO_BAD_HDR;
            }

            uint16_t first_len = read_u16be(hdr + 9 + info->salt_len);
            if (first_len == 0 || first_len > info->max_chunk_len) {
                return SS_CRYPTO_BAD_LEN;
            }

            if (!s->salt_verified) {
                if (replay != nullptr && ss_replay_check_and_add(replay, s->resp_salt, info->salt_len)) {
                    return SS_CRYPTO_REPLAY;
                }
                s->salt_verified = true;
            }

            s->expected_len = first_len;
            s->dec_state = SS_CDEC_WAIT_PAYLOAD;
            break;
        }

        case SS_CDEC_WAIT_LEN: {
            size_t need = 2 + info->tag_len;
            if (avail < need) {
                return SS_CRYPTO_OK;
            }

            uint8_t len_be[2] = {};
            if (!aead_open(s->dec_ctx, s->dec_nonce, src, 2, src + 2, len_be)) {
                return SS_CRYPTO_AUTH_FAIL;
            }
            if (!nonce_increment(s->dec_nonce)) {
                return SS_CRYPTO_ERR;
            }
            ss_buf_consume(in_cipher, need);

            uint16_t plen = read_u16be(len_be);
            if (plen == 0 || plen > info->max_chunk_len) {
                return SS_CRYPTO_BAD_LEN;
            }

            if (!s->salt_verified) {
                if (replay != nullptr && ss_replay_check_and_add(replay, s->resp_salt, info->salt_len)) {
                    return SS_CRYPTO_REPLAY;
                }
                s->salt_verified = true;
            }

            s->expected_len = plen;
            s->dec_state = SS_CDEC_WAIT_PAYLOAD;
            break;
        }

        case SS_CDEC_WAIT_PAYLOAD: {
            size_t need = (size_t)s->expected_len + info->tag_len;
            if (avail < need) {
                return SS_CRYPTO_OK;
            }

            if (!ss_buf_reserve(out_plain, s->expected_len)) {
                return SS_CRYPTO_ERR;
            }
            uint8_t *dst = ss_buf_write_ptr(out_plain);
            if (!aead_open(s->dec_ctx, s->dec_nonce, src, s->expected_len,
                           src + s->expected_len, dst)) {
                return SS_CRYPTO_AUTH_FAIL;
            }
            if (!nonce_increment(s->dec_nonce)) {
                return SS_CRYPTO_ERR;
            }
            ss_buf_commit(out_plain, s->expected_len);
            ss_buf_consume(in_cipher, need);

            s->expected_len = 0;
            s->dec_state = SS_CDEC_WAIT_LEN;
            break;
        }
        }
    }
}

/* ---- SIP022 UDP (client side) ---- */

[[nodiscard]] static ss_crypto_err_t parse_2022_udp_server_body(
    const uint8_t *body, size_t body_len,
    const uint8_t expected_client_session_id[static 8],
    ss_udp2022_resp_meta_t *meta_out,
    uint8_t *payload_out, size_t payload_cap,
    size_t *payload_len_out) {
    /* [type=1 (1B)][timestamp (8B)][client_session_id (8B)][pad_len (2B)][pad][src_addr][payload] */
    if (body_len < 19 + 7 || body[0] != SS2022_TYPE_SERVER) {
        return SS_CRYPTO_BAD_HDR;
    }
    if (!check_timestamp_2022(read_u64be(body + 1))) {
        return SS_CRYPTO_BAD_TIME;
    }
    memcpy(meta_out->client_session_id, body + 9, 8);
    if (CRYPTO_memcmp(meta_out->client_session_id, expected_client_session_id, 8) != 0) {
        return SS_CRYPTO_BAD_HDR;
    }

    uint16_t pad_len = read_u16be(body + 17);
    if (pad_len > SS2022_MAX_PADDING_LEN || 19 + (size_t)pad_len >= body_len) {
        return SS_CRYPTO_BAD_HDR;
    }

    size_t addr_off = 19 + (size_t)pad_len;
    size_t consumed = 0;
    if (ss_addr_parse(body + addr_off, body_len - addr_off, &meta_out->src_addr, &consumed) != SS_ADDR_OK) {
        return SS_CRYPTO_BAD_HDR;
    }

    size_t data_off = addr_off + consumed;
    size_t data_len = body_len - data_off;
    if (data_len > payload_cap) {
        return SS_CRYPTO_ERR;
    }
    if (data_len > 0) {
        memcpy(payload_out, body + data_off, data_len);
    }
    *payload_len_out = data_len;
    return SS_CRYPTO_OK;
}

ss_crypto_err_t ss_aead2022_udp_encrypt_client(const ss_crypto_t *c,
                                               const uint8_t client_session_id[static 8],
                                               uint64_t client_packet_id,
                                               const ss_addr_t *target_addr,
                                               const uint8_t *payload, size_t payload_len,
                                               uint8_t *out_pkt, size_t out_cap,
                                               size_t *out_len) {
    if (c == nullptr || c->info == nullptr || !c->info->is_aead2022 ||
        target_addr == nullptr || out_pkt == nullptr || out_len == nullptr) {
        return SS_CRYPTO_ERR;
    }
    if (payload_len > 0 && payload == nullptr) {
        return SS_CRYPTO_ERR;
    }
    const ss_cipher_info_t *info = c->info;

    uint8_t addr_buf[SS_ADDR_MAX_HEADER_LEN] = {};
    size_t addr_len = 0;
    if (!ss_addr_serialize(target_addr, addr_buf, sizeof(addr_buf), &addr_len)) {
        return SS_CRYPTO_ERR;
    }

    uint16_t pad_len = (payload_len == 0) ? 16 : 0;

    if (info->type == SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305) {
        size_t body_len = 8 + 8 + 1 + 8 + 2 + pad_len + addr_len + payload_len;
        size_t total_len = SS_XCHACHA20_NONCE_LEN + body_len + SS_XCHACHA20_TAG_LEN;
        if (out_cap < total_len || RAND_bytes(out_pkt, (int)SS_XCHACHA20_NONCE_LEN) != 1) {
            return SS_CRYPTO_ERR;
        }

        uint8_t *body = malloc(body_len);
        if (body == nullptr) {
            return SS_CRYPTO_ERR;
        }

        size_t pos = 0;
        memcpy(body + pos, client_session_id, 8); pos += 8;
        write_u64be(body + pos, client_packet_id); pos += 8;
        body[pos++] = SS2022_TYPE_CLIENT;
        write_u64be(body + pos, (uint64_t)time(nullptr)); pos += 8;
        write_u16be(body + pos, pad_len); pos += 2;
        if (pad_len > 0) {
            if (RAND_bytes(body + pos, pad_len) != 1) {
                memset(body + pos, 0, pad_len);
            }
            pos += pad_len;
        }
        memcpy(body + pos, addr_buf, addr_len); pos += addr_len;
        if (payload_len > 0) {
            memcpy(body + pos, payload, payload_len);
            pos += payload_len;
        }

        bool ok = ss_xchacha20_poly1305_seal(c->master_key, out_pkt, nullptr, 0,
                                             body, pos,
                                             out_pkt + SS_XCHACHA20_NONCE_LEN,
                                             out_pkt + SS_XCHACHA20_NONCE_LEN + pos);
        OPENSSL_cleanse(body, body_len);
        free(body);
        if (!ok) {
            return SS_CRYPTO_ERR;
        }
        *out_len = total_len;
        return SS_CRYPTO_OK;
    }

    size_t body_len = 1 + 8 + 2 + pad_len + addr_len + payload_len;
    size_t total_len = 16 + body_len + info->tag_len;
    if (out_cap < total_len) {
        return SS_CRYPTO_ERR;
    }

    uint8_t sep_hdr[16] = {};
    memcpy(sep_hdr, client_session_id, 8);
    write_u64be(sep_hdr + 8, client_packet_id);
    if (!ss_aes_ecb_block(c->master_key, info->key_len, sep_hdr, out_pkt, true)) {
        return SS_CRYPTO_ERR;
    }

    uint8_t subkey[SS_AEAD_MAX_KEY_LEN] = {};
    derive_2022_session_subkey(c->master_key, info->key_len,
                               client_session_id, 8,
                               subkey, info->key_len);

    uint8_t *body = malloc(body_len);
    if (body == nullptr) {
        OPENSSL_cleanse(subkey, sizeof(subkey));
        return SS_CRYPTO_ERR;
    }

    size_t pos = 0;
    body[pos++] = SS2022_TYPE_CLIENT;
    write_u64be(body + pos, (uint64_t)time(nullptr)); pos += 8;
    write_u16be(body + pos, pad_len); pos += 2;
    if (pad_len > 0) {
        if (RAND_bytes(body + pos, pad_len) != 1) {
            memset(body + pos, 0, pad_len);
        }
        pos += pad_len;
    }
    memcpy(body + pos, addr_buf, addr_len); pos += addr_len;
    if (payload_len > 0) {
        memcpy(body + pos, payload, payload_len);
        pos += payload_len;
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    ss_crypto_err_t ret = SS_CRYPTO_ERR;
    if (ctx != nullptr &&
        aead_ctx_init_key(ctx, info, subkey, true) &&
        aead_seal(ctx, sep_hdr + 4, body, pos,
                  out_pkt + 16, out_pkt + 16 + pos)) {
        *out_len = total_len;
        ret = SS_CRYPTO_OK;
    }

    if (ctx != nullptr) {
        EVP_CIPHER_CTX_free(ctx);
    }
    OPENSSL_cleanse(subkey, sizeof(subkey));
    OPENSSL_cleanse(body, body_len);
    free(body);
    return ret;
}

ss_crypto_err_t ss_aead2022_udp_decrypt_server(const ss_crypto_t *c,
                                               const uint8_t expected_client_session_id[static 8],
                                               const uint8_t *pkt, size_t pkt_len,
                                               ss_udp2022_resp_meta_t *meta_out,
                                               uint8_t *payload_out, size_t payload_cap,
                                               size_t *payload_len_out) {
    if (c == nullptr || c->info == nullptr || !c->info->is_aead2022 ||
        pkt == nullptr || meta_out == nullptr ||
        payload_out == nullptr || payload_len_out == nullptr) {
        return SS_CRYPTO_ERR;
    }
    *meta_out = (ss_udp2022_resp_meta_t){};
    const ss_cipher_info_t *info = c->info;

    if (info->type == SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305) {
        if (pkt_len < SS_XCHACHA20_NONCE_LEN + 16 + 26 + SS_XCHACHA20_TAG_LEN) {
            return SS_CRYPTO_AUTH_FAIL;
        }
        size_t ct_len = pkt_len - SS_XCHACHA20_NONCE_LEN - SS_XCHACHA20_TAG_LEN;
        uint8_t *plain = malloc(ct_len);
        if (plain == nullptr) {
            return SS_CRYPTO_ERR;
        }

        if (!ss_xchacha20_poly1305_open(c->master_key, pkt, nullptr, 0,
                                        pkt + SS_XCHACHA20_NONCE_LEN, ct_len,
                                        pkt + SS_XCHACHA20_NONCE_LEN + ct_len,
                                        plain)) {
            free(plain);
            return SS_CRYPTO_AUTH_FAIL;
        }

        memcpy(meta_out->server_session_id, plain, 8);
        meta_out->packet_id = read_u64be(plain + 8);

        ss_crypto_err_t rc = parse_2022_udp_server_body(plain + 16, ct_len - 16,
                                                        expected_client_session_id,
                                                        meta_out, payload_out, payload_cap,
                                                        payload_len_out);
        OPENSSL_cleanse(plain, ct_len);
        free(plain);
        return rc;
    }

    if (pkt_len < 16 + 26 + info->tag_len) {
        return SS_CRYPTO_AUTH_FAIL;
    }

    uint8_t sep_hdr[16] = {};
    if (!ss_aes_ecb_block(c->master_key, info->key_len, pkt, sep_hdr, false)) {
        return SS_CRYPTO_ERR;
    }
    memcpy(meta_out->server_session_id, sep_hdr, 8);
    meta_out->packet_id = read_u64be(sep_hdr + 8);

    uint8_t subkey[SS_AEAD_MAX_KEY_LEN] = {};
    derive_2022_session_subkey(c->master_key, info->key_len,
                               meta_out->server_session_id, 8,
                               subkey, info->key_len);

    size_t ct_len = pkt_len - 16 - info->tag_len;
    uint8_t *body = malloc(ct_len);
    if (body == nullptr) {
        OPENSSL_cleanse(subkey, sizeof(subkey));
        return SS_CRYPTO_ERR;
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    bool dec_ok = ctx != nullptr &&
                  aead_ctx_init_key(ctx, info, subkey, false) &&
                  aead_open(ctx, sep_hdr + 4,
                            pkt + 16, ct_len,
                            pkt + 16 + ct_len, body);
    if (ctx != nullptr) {
        EVP_CIPHER_CTX_free(ctx);
    }
    OPENSSL_cleanse(subkey, sizeof(subkey));

    if (!dec_ok) {
        free(body);
        return SS_CRYPTO_AUTH_FAIL;
    }

    ss_crypto_err_t rc = parse_2022_udp_server_body(body, ct_len,
                                                    expected_client_session_id,
                                                    meta_out, payload_out, payload_cap,
                                                    payload_len_out);
    OPENSSL_cleanse(body, ct_len);
    free(body);
    return rc;
}
