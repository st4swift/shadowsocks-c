#include "xchacha20.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <string.h>

[[nodiscard]] static inline uint32_t rotl32(uint32_t x, unsigned n) {
    return (x << n) | (x >> (32U - n));
}

[[nodiscard]] static inline uint32_t load_le32(const uint8_t *p) {
    return ((uint32_t)p[0])       |
           ((uint32_t)p[1] << 8)  |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline void store_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static inline void chacha_qr(uint32_t s[static 16], size_t a, size_t b, size_t c, size_t d) {
    s[a] += s[b]; s[d] = rotl32(s[d] ^ s[a], 16);
    s[c] += s[d]; s[b] = rotl32(s[b] ^ s[c], 12);
    s[a] += s[b]; s[d] = rotl32(s[d] ^ s[a], 8);
    s[c] += s[d]; s[b] = rotl32(s[b] ^ s[c], 7);
}

void ss_hchacha20(const uint8_t key[static 32],
                  const uint8_t nonce16[static 16],
                  uint8_t out_subkey[static 32]) {
    uint32_t s[16] = {
        0x61707865U, 0x3320646EU, 0x79622D32U, 0x6B206574U,
    };
    for (size_t i = 0; i < 8; i++) {
        s[4 + i] = load_le32(key + i * 4);
    }
    for (size_t i = 0; i < 4; i++) {
        s[12 + i] = load_le32(nonce16 + i * 4);
    }

    for (int i = 0; i < 10; i++) {
        chacha_qr(s, 0, 4,  8, 12);
        chacha_qr(s, 1, 5,  9, 13);
        chacha_qr(s, 2, 6, 10, 14);
        chacha_qr(s, 3, 7, 11, 15);
        chacha_qr(s, 0, 5, 10, 15);
        chacha_qr(s, 1, 6, 11, 12);
        chacha_qr(s, 2, 7,  8, 13);
        chacha_qr(s, 3, 4,  9, 14);
    }

    for (size_t i = 0; i < 4; i++) {
        store_le32(out_subkey + i * 4, s[i]);
        store_le32(out_subkey + 16 + i * 4, s[12 + i]);
    }
    OPENSSL_cleanse(s, sizeof(s));
}

bool ss_xchacha20_poly1305_seal(const uint8_t key[static 32],
                                const uint8_t nonce24[static 24],
                                const uint8_t *aad, size_t aad_len,
                                const uint8_t *plain, size_t plain_len,
                                uint8_t *cipher_out,
                                uint8_t tag_out[static 16]) {
    uint8_t subkey[32] = {};
    uint8_t ietf_nonce[12] = {};

    ss_hchacha20(key, nonce24, subkey);
    memcpy(ietf_nonce + 4, nonce24 + 16, 8);

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (ctx == nullptr) {
        OPENSSL_cleanse(subkey, sizeof(subkey));
        return false;
    }

    bool ok = false;
    int outl = 0, finl = 0;
    if (EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(), nullptr, nullptr, nullptr) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr) == 1 &&
        EVP_EncryptInit_ex(ctx, nullptr, nullptr, subkey, ietf_nonce) == 1) {
        ok = true;
        if (aad != nullptr && aad_len > 0) {
            int aadl = 0;
            if (EVP_EncryptUpdate(ctx, nullptr, &aadl, aad, (int)aad_len) != 1) {
                ok = false;
            }
        }
        if (ok && plain_len > 0) {
            if (EVP_EncryptUpdate(ctx, cipher_out, &outl, plain, (int)plain_len) != 1) {
                ok = false;
            }
        }
        if (ok && EVP_EncryptFinal_ex(ctx, cipher_out + outl, &finl) != 1) {
            ok = false;
        }
        if (ok && (size_t)(outl + finl) != plain_len) {
            ok = false;
        }
        if (ok && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag_out) != 1) {
            ok = false;
        }
    }

    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(subkey, sizeof(subkey));
    return ok;
}

bool ss_xchacha20_poly1305_open(const uint8_t key[static 32],
                                const uint8_t nonce24[static 24],
                                const uint8_t *aad, size_t aad_len,
                                const uint8_t *cipher, size_t cipher_len,
                                const uint8_t tag[static 16],
                                uint8_t *plain_out) {
    uint8_t subkey[32] = {};
    uint8_t ietf_nonce[12] = {};

    ss_hchacha20(key, nonce24, subkey);
    memcpy(ietf_nonce + 4, nonce24 + 16, 8);

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (ctx == nullptr) {
        OPENSSL_cleanse(subkey, sizeof(subkey));
        return false;
    }

    bool ok = false;
    int outl = 0, finl = 0;
    if (EVP_DecryptInit_ex(ctx, EVP_chacha20_poly1305(), nullptr, nullptr, nullptr) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr) == 1 &&
        EVP_DecryptInit_ex(ctx, nullptr, nullptr, subkey, ietf_nonce) == 1) {
        ok = true;
        if (aad != nullptr && aad_len > 0) {
            int aadl = 0;
            if (EVP_DecryptUpdate(ctx, nullptr, &aadl, aad, (int)aad_len) != 1) {
                ok = false;
            }
        }
        if (ok && cipher_len > 0) {
            if (EVP_DecryptUpdate(ctx, plain_out, &outl, cipher, (int)cipher_len) != 1) {
                ok = false;
            }
        }
        if (ok && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, (void *)tag) != 1) {
            ok = false;
        }
        if (ok && EVP_DecryptFinal_ex(ctx, plain_out + outl, &finl) != 1) {
            ok = false;
        }
        if (ok && (size_t)(outl + finl) != cipher_len) {
            ok = false;
        }
    }

    if (!ok && cipher_len > 0 && plain_out != nullptr) {
        memset(plain_out, 0, cipher_len);
    }

    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(subkey, sizeof(subkey));
    return ok;
}
