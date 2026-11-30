#include "addr.h"
#include "base64.h"
#include "blake3.h"
#include "buffer.h"
#include "client_config.h"
#include "config.h"
#include "crypto.h"
#include "replay.h"
#include "sysproxy.h"
#include "xchacha20.h"

#include <arpa/inet.h>
#include <assert.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static int hex_to_bytes(const char *hex, uint8_t *out, size_t max_len) {
    size_t slen = strlen(hex);
    if (slen % 2 != 0 || slen / 2 > max_len) {
        return -1;
    }
    for (size_t i = 0; i < slen / 2; i++) {
        unsigned int v = 0;
        if (sscanf(hex + i * 2, "%2x", &v) != 1) {
            return -1;
        }
        out[i] = (uint8_t)v;
    }
    return (int)(slen / 2);
}

static void write_u16be_t(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8) & 0xFFU);
    p[1] = (uint8_t)(v & 0xFFU);
}

static void write_u64be_t(uint8_t *p, uint64_t v) {
    for (int i = 7; i >= 0; i--) {
        p[i] = (uint8_t)(v & 0xFFU);
        v >>= 8;
    }
}

static uint16_t read_u16be_t(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint64_t read_u64be_t(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) {
        v = (v << 8) | p[i];
    }
    return v;
}

static void inc_nonce_le(uint8_t nonce[static 12]) {
    uint16_t c = 1;
    for (int i = 0; i < 12; i++) {
        c += nonce[i];
        nonce[i] = (uint8_t)(c & 0xFFU);
        c >>= 8;
    }
}

static void ref_aead_seal(const EVP_CIPHER *evp, const uint8_t *key, const uint8_t nonce[static 12],
                          const uint8_t *plain, size_t len, uint8_t *out, uint8_t tag[static 16]) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int outl = 0, finl = 0;
    assert(ctx != nullptr);
    assert(EVP_EncryptInit_ex(ctx, evp, nullptr, nullptr, nullptr) == 1);
    assert(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr) == 1);
    assert(EVP_EncryptInit_ex(ctx, nullptr, nullptr, key, nonce) == 1);
    if (len > 0) {
        assert(EVP_EncryptUpdate(ctx, out, &outl, plain, (int)len) == 1);
    }
    assert(EVP_EncryptFinal_ex(ctx, out + outl, &finl) == 1);
    assert(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag) == 1);
    EVP_CIPHER_CTX_free(ctx);
}

static bool ref_aead_open(const EVP_CIPHER *evp, const uint8_t *key, const uint8_t nonce[static 12],
                          const uint8_t *ct, size_t len, const uint8_t tag[static 16], uint8_t *out) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int outl = 0, finl = 0;
    assert(ctx != nullptr);
    assert(EVP_DecryptInit_ex(ctx, evp, nullptr, nullptr, nullptr) == 1);
    assert(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr) == 1);
    assert(EVP_DecryptInit_ex(ctx, nullptr, nullptr, key, nonce) == 1);
    if (len > 0) {
        assert(EVP_DecryptUpdate(ctx, out, &outl, ct, (int)len) == 1);
    }
    assert(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, (void *)tag) == 1);
    int ok = EVP_DecryptFinal_ex(ctx, out + outl, &finl);
    EVP_CIPHER_CTX_free(ctx);
    return ok == 1;
}

static void test_blake3_official_vectors(void) {
    uint8_t out[131] = {}, exp[131] = {};

    ss_blake3_hash("", 0, out, 32);
    assert(hex_to_bytes("af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262", exp, 32) == 32);
    assert(memcmp(out, exp, 32) == 0);

    uint8_t in65[65] = {};
    for (size_t i = 0; i < sizeof(in65); i++) in65[i] = (uint8_t)(i % 251);

    ss_blake3_hash(in65, sizeof(in65), out, 131);
    assert(hex_to_bytes(
        "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee"
        "0e16e0a4749d6811dd1d6d1265c29729b1b75a9ac346cf93f0e1d7296dfcfd43"
        "13b3a227faaaaf7757cc95b4e87a49be3b8a270a12020233509b1c3632b3485e"
        "ef309d0abc4a4a696c9decc6e90454b53b000f456a3f10079072baaf7a981653"
        "221f2c", exp, 131) == 131);
    assert(memcmp(out, exp, 131) == 0);

    ss_blake3_derive_key("BLAKE3 2019-12-27 16:29:52 test vectors context", in65, sizeof(in65), out, 131);
    assert(hex_to_bytes(
        "51fd05c3c1cfbc8ed67d139ad76f5cf8236cd2acd26627a30c104dfd9d3ff8a8"
        "2b02e8bd36d8498a75ad8c8e9b15eb386970283d6dd42c8ae7911cc592887fdb"
        "e26a0a5f0bf821cd92986c60b2502c9be3f98a9c133a7e8045ea867e0828c725"
        "2e739321f7c2d65daee4468eb4429efae469a42763f1f94977435d10dccae3e3"
        "dce88d", exp, 131) == 131);
    assert(memcmp(out, exp, 131) == 0);

    uint8_t in1025[1025] = {};
    for (size_t i = 0; i < sizeof(in1025); i++) in1025[i] = (uint8_t)(i % 251);

    ss_blake3_hash(in1025, sizeof(in1025), out, 131);
    assert(hex_to_bytes(
        "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"
        "f4c4a22b4b399155358a994e52bf255de60035742ec71bd08ac275a1b51cc6bf"
        "e332b0ef84b409108cda080e6269ed4b3e2c3f7d722aa4cdc98d16deb554e562"
        "7be8f955c98e1d5f9565a9194cad0c4285f93700062d9595adb992ae68ff1280"
        "0ab67a", exp, 131) == 131);
    assert(memcmp(out, exp, 131) == 0);

    ss_blake3_derive_key("BLAKE3 2019-12-27 16:29:52 test vectors context", in1025, sizeof(in1025), out, 131);
    assert(hex_to_bytes(
        "effaa245f065fbf82ac186839a249707c3bddf6d3fdda22d1b95a3c970379bcb"
        "5d31013a167509e9066273ab6e2123bc835b408b067d88f96addb550d96b6852"
        "dad38e320b9d940f86db74d398c770f462118b35d2724efa13da97194491d96d"
        "d37c3c09cbef665953f2ee85ec83d88b88d11547a6f911c8217cca46defa2751"
        "e7f3ad", exp, 131) == 131);
    assert(memcmp(out, exp, 131) == 0);

    printf("[PASS] test_blake3_official_vectors\n");
}

static void test_xchacha20_official_vectors(void) {
    uint8_t key[32] = {}, nonce16[16] = {}, subkey[32] = {}, expected[32] = {};
    assert(hex_to_bytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", key, 32) == 32);
    assert(hex_to_bytes("000000090000004a0000000031415927", nonce16, 16) == 16);
    assert(hex_to_bytes("82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc", expected, 32) == 32);

    ss_hchacha20(key, nonce16, subkey);
    assert(memcmp(subkey, expected, 32) == 0);

    uint8_t nonce24[24] = {};
    assert(RAND_bytes(nonce24, sizeof(nonce24)) == 1);
    const char *msg = "SIP022 2022-blake3-chacha20-poly1305 UDP test";
    const char *aad = "associated-data";
    uint8_t ct[128] = {}, pt[128] = {}, tag[16] = {};

    assert(ss_xchacha20_poly1305_seal(key, nonce24, (const uint8_t *)aad, strlen(aad),
                                      (const uint8_t *)msg, strlen(msg), ct, tag));
    assert(ss_xchacha20_poly1305_open(key, nonce24, (const uint8_t *)aad, strlen(aad),
                                      ct, strlen(msg), tag, pt));
    assert(memcmp(pt, msg, strlen(msg)) == 0);

    tag[0] ^= 0x01;
    assert(!ss_xchacha20_poly1305_open(key, nonce24, (const uint8_t *)aad, strlen(aad),
                                       ct, strlen(msg), tag, pt));

    printf("[PASS] test_xchacha20_official_vectors\n");
}

static void test_base64(void) {
    uint8_t raw16[16] = {}, dec[64] = {};
    char b64[64] = {};
    size_t b64_len = 0, dec_len = 0;

    for (size_t i = 0; i < 16; i++) raw16[i] = (uint8_t)(i * 11 + 3);
    assert(ss_base64_encode(raw16, 16, b64, sizeof(b64), &b64_len));
    assert(b64_len == 24);
    assert(ss_base64_decode(b64, b64_len, dec, sizeof(dec), &dec_len));
    assert(dec_len == 16 && memcmp(dec, raw16, 16) == 0);

    assert(!ss_base64_decode("abc", 3, dec, sizeof(dec), &dec_len));
    assert(!ss_base64_decode("!!!!", 4, dec, sizeof(dec), &dec_len));
    assert(!ss_base64_decode("AB==", 4, dec, sizeof(dec), &dec_len));

    printf("[PASS] test_base64\n");
}

static void test_udp_sliding_window(void) {
    ss_udp_window_t w = {};
    ss_udp_window_init(&w);

    assert(!ss_udp_window_is_replay(&w, 0));
    assert(ss_udp_window_is_replay(&w, 0));
    assert(!ss_udp_window_is_replay(&w, 1));
    assert(!ss_udp_window_is_replay(&w, 100));
    assert(!ss_udp_window_is_replay(&w, 50));
    assert(ss_udp_window_is_replay(&w, 50));
    assert(ss_udp_window_is_replay(&w, 100));
    assert(!ss_udp_window_is_replay(&w, 3'000));
    assert(ss_udp_window_is_replay(&w, 100));
    assert(!ss_udp_window_is_replay(&w, 3'000 - 2'047));
    assert(ss_udp_window_is_replay(&w, 3'000 - 2'048));

    printf("[PASS] test_udp_sliding_window\n");
}

static void test_evp_bytes_to_key(void) {
    const char *pw = "foobar";
    uint8_t k1[32] = {}, k2[32] = {}, iv[16] = {};

    assert(ss_evp_bytes_to_key((const uint8_t *)pw, strlen(pw), k1, 32));
    int r = EVP_BytesToKey(EVP_aes_256_cfb(), EVP_md5(), nullptr,
                           (const unsigned char *)pw, (int)strlen(pw), 1, k2, iv);
    assert(r == 32 && memcmp(k1, k2, 32) == 0);

    uint8_t k16[16] = {}, exp[16] = {};
    assert(ss_evp_bytes_to_key((const uint8_t *)pw, strlen(pw), k16, 16));
    assert(hex_to_bytes("3858f62230ac3c915f300c664312c63f", exp, 16) == 16);
    assert(memcmp(k16, exp, 16) == 0);

    printf("[PASS] test_evp_bytes_to_key\n");
}

static void test_hkdf_sha1_rfc5869(void) {
    uint8_t ikm4[11];
    memset(ikm4, 0x0b, sizeof(ikm4));
    uint8_t salt[13] = {}, info[10] = {}, exp4[42] = {}, okm[42] = {};
    assert(hex_to_bytes("000102030405060708090a0b0c", salt, sizeof(salt)) == 13);
    assert(hex_to_bytes("f0f1f2f3f4f5f6f7f8f9", info, sizeof(info)) == 10);
    assert(hex_to_bytes(
        "085a01ea1b10f36933068b56efa5ad81"
        "a4f14b822f5b091568a9cdd4f155fda2"
        "c22e422478d305f3f896", exp4, sizeof(exp4)) == 42);
    assert(ss_hkdf_sha1(salt, sizeof(salt), ikm4, sizeof(ikm4), info, sizeof(info), okm, sizeof(okm)));
    assert(memcmp(okm, exp4, sizeof(okm)) == 0);

    uint8_t ikm6[22];
    memset(ikm6, 0x0b, sizeof(ikm6));
    uint8_t exp6[42] = {};
    assert(hex_to_bytes(
        "0ac1af7002b3d761d1e55298da9d0506"
        "b9ae52057220a306e07b6b87e8df21d0"
        "ea00033de03984d34918", exp6, sizeof(exp6)) == 42);
    assert(ss_hkdf_sha1(nullptr, 0, ikm6, sizeof(ikm6), nullptr, 0, okm, sizeof(okm)));
    assert(memcmp(okm, exp6, sizeof(okm)) == 0);

    printf("[PASS] test_hkdf_sha1_rfc5869\n");
}

static void test_aead2017_for_method(const char *method) {
    ss_crypto_t crypto = {};
    assert(ss_crypto_init(&crypto, method, "correct-horse-battery-staple"));

    ss_replay_filter_t replay = {};
    assert(ss_replay_init_custom(&replay, 14, 1'000));

    static constexpr size_t TOTAL_LEN = 50'000;
    uint8_t *plain = malloc(TOTAL_LEN);
    assert(plain != nullptr);
    for (size_t i = 0; i < TOTAL_LEN; i++) plain[i] = (uint8_t)((i * 131 + 17) & 0xFFU);

    ss_aead_stream_t enc_s = {}, dec_s = {};
    assert(ss_aead_stream_init(&enc_s, &crypto));
    assert(ss_aead_stream_init(&dec_s, &crypto));

    ss_buf_t cipher_all = {}, wire_in = {}, plain_out = {};
    assert(ss_buf_init(&cipher_all, 1'024));
    assert(ss_buf_init(&wire_in, 256));
    assert(ss_buf_init(&plain_out, 1'024));

    assert(ss_aead_stream_encrypt(&enc_s, plain, 100, &cipher_all) == SS_CRYPTO_OK);
    assert(ss_aead_stream_encrypt(&enc_s, plain + 100, TOTAL_LEN - 100, &cipher_all) == SS_CRYPTO_OK);

    size_t ct_len = ss_buf_len(&cipher_all);
    uint8_t *ct_copy = malloc(ct_len);
    memcpy(ct_copy, ss_buf_read_ptr(&cipher_all), ct_len);

    size_t pos = 0;
    static constexpr size_t steps[] = { 1, 2, 3, 5, 7, 13, 29, 64, 511, 2'048 };
    size_t pat = 0;
    while (pos < ct_len) {
        size_t step = steps[pat++ % (sizeof(steps) / sizeof(steps[0]))];
        if (step > ct_len - pos) step = ct_len - pos;
        assert(ss_buf_append(&wire_in, ct_copy + pos, step));
        pos += step;
        assert(ss_aead_stream_decrypt(&dec_s, &wire_in, &plain_out, &replay) == SS_CRYPTO_OK);
    }
    assert(ss_buf_len(&wire_in) == 0);
    assert(ss_buf_len(&plain_out) == TOTAL_LEN);
    assert(memcmp(ss_buf_read_ptr(&plain_out), plain, TOTAL_LEN) == 0);

    /* Replay rejected */
    {
        ss_aead_stream_t rep = {};
        ss_buf_t ri = {}, ro = {};
        assert(ss_aead_stream_init(&rep, &crypto));
        assert(ss_buf_init(&ri, ct_len));
        assert(ss_buf_init(&ro, 128));
        assert(ss_buf_append(&ri, ct_copy, ct_len));
        assert(ss_aead_stream_decrypt(&rep, &ri, &ro, &replay) == SS_CRYPTO_REPLAY);
        ss_aead_stream_free(&rep);
        ss_buf_free(&ri);
        ss_buf_free(&ro);
    }

    /* UDP roundtrip + replay */
    {
        const char *msg = "Hello Shadowsocks AEAD-2017 UDP!";
        uint8_t pkt[256] = {}, out[256] = {};
        size_t pkt_len = 0, out_len = 0;
        assert(ss_aead_udp_encrypt(&crypto, (const uint8_t *)msg, strlen(msg),
                                   pkt, sizeof(pkt), &pkt_len) == SS_CRYPTO_OK);
        assert(ss_aead_udp_decrypt(&crypto, &replay, pkt, pkt_len,
                                   out, sizeof(out), &out_len) == SS_CRYPTO_OK);
        assert(out_len == strlen(msg) && memcmp(out, msg, out_len) == 0);
        assert(ss_aead_udp_decrypt(&crypto, &replay, pkt, pkt_len,
                                   out, sizeof(out), &out_len) == SS_CRYPTO_REPLAY);
    }

    free(ct_copy);
    free(plain);
    ss_buf_free(&cipher_all);
    ss_buf_free(&wire_in);
    ss_buf_free(&plain_out);
    ss_aead_stream_free(&enc_s);
    ss_aead_stream_free(&dec_s);
    ss_replay_free(&replay);
    ss_crypto_clear(&crypto);
}

static void build_2022_tcp_request(const ss_cipher_info_t *info,
                                   const uint8_t *psk,
                                   const uint8_t *salt,
                                   uint64_t timestamp,
                                   const ss_addr_t *target,
                                   uint16_t pad_len,
                                   const uint8_t *init_payload, size_t init_len,
                                   const uint8_t *extra_payload, size_t extra_len,
                                   ss_buf_t *wire_out) {
    assert(ss_buf_append(wire_out, salt, info->salt_len));

    uint8_t km[64] = {}, subkey[32] = {}, nonce[12] = {};
    memcpy(km, psk, info->key_len);
    memcpy(km + info->key_len, salt, info->salt_len);
    ss_blake3_derive_key(SS2022_SESSION_SUBKEY_CTX, km, info->key_len + info->salt_len,
                         subkey, info->key_len);

    uint8_t addr_buf[SS_ADDR_MAX_HEADER_LEN] = {};
    size_t addr_len = 0;
    assert(ss_addr_serialize(target, addr_buf, sizeof(addr_buf), &addr_len));
    size_t var_len = addr_len + 2 + pad_len + init_len;

    uint8_t fix_pt[11] = {}, fix_ct[11 + 16] = {};
    fix_pt[0] = SS2022_TYPE_CLIENT;
    write_u64be_t(fix_pt + 1, timestamp);
    write_u16be_t(fix_pt + 9, (uint16_t)var_len);
    ref_aead_seal(info->evp_fn(), subkey, nonce, fix_pt, 11, fix_ct, fix_ct + 11);
    inc_nonce_le(nonce);
    assert(ss_buf_append(wire_out, fix_ct, sizeof(fix_ct)));

    uint8_t *var_pt = malloc(var_len);
    uint8_t *var_ct = malloc(var_len + 16);
    memcpy(var_pt, addr_buf, addr_len);
    write_u16be_t(var_pt + addr_len, pad_len);
    if (pad_len > 0) memset(var_pt + addr_len + 2, 0x5A, pad_len);
    if (init_len > 0) memcpy(var_pt + addr_len + 2 + pad_len, init_payload, init_len);

    ref_aead_seal(info->evp_fn(), subkey, nonce, var_pt, var_len, var_ct, var_ct + var_len);
    inc_nonce_le(nonce);
    assert(ss_buf_append(wire_out, var_ct, var_len + 16));
    free(var_pt);
    free(var_ct);

    size_t off = 0;
    while (off < extra_len) {
        size_t clen = extra_len - off;
        if (clen > SS_AEAD2022_MAX_CHUNK) clen = SS_AEAD2022_MAX_CHUNK;
        uint8_t lpt[2] = {}, lct[2 + 16] = {};
        write_u16be_t(lpt, (uint16_t)clen);
        ref_aead_seal(info->evp_fn(), subkey, nonce, lpt, 2, lct, lct + 2);
        inc_nonce_le(nonce);
        assert(ss_buf_append(wire_out, lct, sizeof(lct)));

        uint8_t *pct = malloc(clen + 16);
        ref_aead_seal(info->evp_fn(), subkey, nonce, extra_payload + off, clen, pct, pct + clen);
        inc_nonce_le(nonce);
        assert(ss_buf_append(wire_out, pct, clen + 16));
        free(pct);
        off += clen;
    }
}

static void verify_2022_tcp_response(const ss_cipher_info_t *info,
                                     const uint8_t *psk,
                                     const uint8_t *expected_req_salt,
                                     const uint8_t *wire, size_t wire_len,
                                     const uint8_t *expected_plain, size_t expected_len) {
    assert(wire_len > info->salt_len);
    const uint8_t *resp_salt = wire;
    size_t pos = info->salt_len;

    uint8_t km[64] = {}, subkey[32] = {}, nonce[12] = {};
    memcpy(km, psk, info->key_len);
    memcpy(km + info->key_len, resp_salt, info->salt_len);
    ss_blake3_derive_key(SS2022_SESSION_SUBKEY_CTX, km, info->key_len + info->salt_len,
                         subkey, info->key_len);

    size_t hdr_len = 1 + 8 + info->salt_len + 2;
    uint8_t hdr[64] = {};
    assert(pos + hdr_len + 16 <= wire_len);
    assert(ref_aead_open(info->evp_fn(), subkey, nonce,
                         wire + pos, hdr_len, wire + pos + hdr_len, hdr));
    inc_nonce_le(nonce);
    pos += hdr_len + 16;

    assert(hdr[0] == SS2022_TYPE_SERVER);
    assert(llabs((long long)time(nullptr) - (long long)read_u64be_t(hdr + 1)) <= 30);
    assert(memcmp(hdr + 9, expected_req_salt, info->salt_len) == 0);
    uint16_t first_len = read_u16be_t(hdr + 9 + info->salt_len);
    assert(first_len > 0);

    ss_buf_t plain = {};
    assert(ss_buf_init(&plain, expected_len));

    assert(pos + first_len + 16 <= wire_len);
    uint8_t *p1 = malloc(first_len);
    assert(ref_aead_open(info->evp_fn(), subkey, nonce,
                         wire + pos, first_len, wire + pos + first_len, p1));
    inc_nonce_le(nonce);
    pos += first_len + 16;
    assert(ss_buf_append(&plain, p1, first_len));
    free(p1);

    while (pos < wire_len) {
        uint8_t lpt[2] = {};
        assert(pos + 2 + 16 <= wire_len);
        assert(ref_aead_open(info->evp_fn(), subkey, nonce,
                             wire + pos, 2, wire + pos + 2, lpt));
        inc_nonce_le(nonce);
        pos += 2 + 16;
        uint16_t clen = read_u16be_t(lpt);
        assert(pos + clen + 16 <= wire_len);
        uint8_t *pc = malloc(clen);
        assert(ref_aead_open(info->evp_fn(), subkey, nonce,
                             wire + pos, clen, wire + pos + clen, pc));
        inc_nonce_le(nonce);
        pos += clen + 16;
        assert(ss_buf_append(&plain, pc, clen));
        free(pc);
    }

    assert(ss_buf_len(&plain) == expected_len);
    assert(memcmp(ss_buf_read_ptr(&plain), expected_plain, expected_len) == 0);
    ss_buf_free(&plain);
}

static size_t build_2022_udp_client_pkt(const ss_cipher_info_t *info,
                                        const uint8_t *psk,
                                        const uint8_t sid[static 8], uint64_t pid,
                                        uint64_t timestamp, uint16_t pad_len,
                                        const ss_addr_t *target,
                                        const uint8_t *payload, size_t payload_len,
                                        uint8_t *out, size_t out_cap) {
    uint8_t addr_buf[SS_ADDR_MAX_HEADER_LEN] = {};
    size_t addr_len = 0;
    assert(ss_addr_serialize(target, addr_buf, sizeof(addr_buf), &addr_len));

    if (info->type == SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305) {
        size_t body_len = 8 + 8 + 1 + 8 + 2 + pad_len + addr_len + payload_len;
        size_t total = 24 + body_len + 16;
        assert(total <= out_cap);
        assert(RAND_bytes(out, 24) == 1);

        uint8_t *body = malloc(body_len);
        size_t p = 0;
        memcpy(body + p, sid, 8); p += 8;
        write_u64be_t(body + p, pid); p += 8;
        body[p++] = SS2022_TYPE_CLIENT;
        write_u64be_t(body + p, timestamp); p += 8;
        write_u16be_t(body + p, pad_len); p += 2;
        if (pad_len > 0) { memset(body + p, 0xCC, pad_len); p += pad_len; }
        memcpy(body + p, addr_buf, addr_len); p += addr_len;
        if (payload_len > 0) { memcpy(body + p, payload, payload_len); p += payload_len; }

        assert(ss_xchacha20_poly1305_seal(psk, out, nullptr, 0, body, p, out + 24, out + 24 + p));
        free(body);
        return total;
    }

    uint8_t sep_hdr[16] = {};
    memcpy(sep_hdr, sid, 8);
    write_u64be_t(sep_hdr + 8, pid);
    assert(ss_aes_ecb_block(psk, info->key_len, sep_hdr, out, true));

    uint8_t km[40] = {}, subkey[32] = {};
    memcpy(km, psk, info->key_len);
    memcpy(km + info->key_len, sid, 8);
    ss_blake3_derive_key(SS2022_SESSION_SUBKEY_CTX, km, info->key_len + 8, subkey, info->key_len);

    size_t body_len = 1 + 8 + 2 + pad_len + addr_len + payload_len;
    assert(16 + body_len + 16 <= out_cap);
    uint8_t *body = malloc(body_len);
    size_t p = 0;
    body[p++] = SS2022_TYPE_CLIENT;
    write_u64be_t(body + p, timestamp); p += 8;
    write_u16be_t(body + p, pad_len); p += 2;
    if (pad_len > 0) { memset(body + p, 0xAB, pad_len); p += pad_len; }
    memcpy(body + p, addr_buf, addr_len); p += addr_len;
    if (payload_len > 0) { memcpy(body + p, payload, payload_len); p += payload_len; }

    ref_aead_seal(info->evp_fn(), subkey, sep_hdr + 4, body, p, out + 16, out + 16 + p);
    free(body);
    return 16 + p + 16;
}

static void test_sip022_for_method(const char *method) {
    const ss_cipher_info_t *info = ss_cipher_find(method);
    assert(info != nullptr && info->is_aead2022);

    uint8_t psk[32] = {};
    char psk_b64[64] = {};
    assert(RAND_bytes(psk, (int)info->key_len) == 1);
    assert(ss_base64_encode(psk, info->key_len, psk_b64, sizeof(psk_b64), nullptr));

    ss_crypto_t crypto = {};
    assert(ss_crypto_init(&crypto, method, psk_b64));

    /* Wrong key length & SIP023 colon chains must be rejected */
    ss_crypto_t bad_c = {};
    assert(!ss_crypto_init(&bad_c, method, "AAAA"));
    char chain[140] = {};
    snprintf(chain, sizeof(chain), "%s:%s", psk_b64, psk_b64);
    assert(!ss_crypto_init(&bad_c, method, chain));

    ss_replay_filter_t replay = {};
    assert(ss_replay_init_custom(&replay, 14, 1'000));

    ss_addr_t target = { .atyp = SS_ATYP_DOMAIN, .port = 443 };
    strcpy(target.host.domain, "shadowsocks.org");
    target.domain_len = (uint8_t)strlen("shadowsocks.org");

    uint8_t salt[32] = {};
    assert(RAND_bytes(salt, (int)info->salt_len) == 1);
    const char *init_msg = "GET / HTTP/1.1\r\n";
    static constexpr size_t EXTRA_LEN = 80'000;
    uint8_t *extra = malloc(EXTRA_LEN);
    for (size_t i = 0; i < EXTRA_LEN; i++) extra[i] = (uint8_t)((i * 29 + 5) & 0xFFU);

    ss_buf_t wire = {}, plain_out = {}, resp_wire = {};
    assert(ss_buf_init(&wire, 4'096));
    assert(ss_buf_init(&plain_out, 4'096));
    assert(ss_buf_init(&resp_wire, 4'096));

    build_2022_tcp_request(info, psk, salt, (uint64_t)time(nullptr),
                           &target, 77,
                           (const uint8_t *)init_msg, strlen(init_msg),
                           extra, EXTRA_LEN, &wire);

    size_t wlen = ss_buf_len(&wire);
    uint8_t *wcopy = malloc(wlen);
    memcpy(wcopy, ss_buf_read_ptr(&wire), wlen);

    ss_aead_stream_t srv_s = {};
    assert(ss_aead_stream_init(&srv_s, &crypto));

    ss_buf_t feed = {};
    assert(ss_buf_init(&feed, 256));
    size_t pos = 0;
    while (pos < wlen) {
        size_t step = (pos < 200) ? 7 : 4'096;
        if (step > wlen - pos) step = wlen - pos;
        assert(ss_buf_append(&feed, wcopy + pos, step));
        pos += step;
        assert(ss_aead_stream_decrypt(&srv_s, &feed, &plain_out, &replay) == SS_CRYPTO_OK);
    }
    assert(srv_s.has_2022_target);
    assert(srv_s.target_2022.atyp == SS_ATYP_DOMAIN && srv_s.target_2022.port == 443);
    assert(strcmp(srv_s.target_2022.host.domain, "shadowsocks.org") == 0);
    assert(ss_buf_len(&plain_out) == strlen(init_msg) + EXTRA_LEN);
    assert(memcmp(ss_buf_read_ptr(&plain_out), init_msg, strlen(init_msg)) == 0);
    assert(memcmp(ss_buf_read_ptr(&plain_out) + strlen(init_msg), extra, EXTRA_LEN) == 0);

    static constexpr size_t RESP_LEN = 75'000;
    uint8_t *resp_plain = malloc(RESP_LEN);
    for (size_t i = 0; i < RESP_LEN; i++) resp_plain[i] = (uint8_t)((i * 53 + 11) & 0xFFU);
    assert(ss_aead_stream_encrypt(&srv_s, resp_plain, RESP_LEN, &resp_wire) == SS_CRYPTO_OK);
    verify_2022_tcp_response(info, psk, salt,
                             ss_buf_read_ptr(&resp_wire), ss_buf_len(&resp_wire),
                             resp_plain, RESP_LEN);

    /* Salt replay rejected */
    {
        ss_aead_stream_t rep = {};
        ss_buf_t ri = {}, ro = {};
        assert(ss_aead_stream_init(&rep, &crypto));
        assert(ss_buf_init(&ri, wlen));
        assert(ss_buf_init(&ro, 64));
        assert(ss_buf_append(&ri, wcopy, wlen));
        assert(ss_aead_stream_decrypt(&rep, &ri, &ro, &replay) == SS_CRYPTO_REPLAY);
        ss_aead_stream_free(&rep);
        ss_buf_free(&ri);
        ss_buf_free(&ro);
    }

    /* Expired timestamp rejected */
    {
        uint8_t salt2[32] = {};
        assert(RAND_bytes(salt2, (int)info->salt_len) == 1);
        ss_buf_t bw = {}, bo = {};
        assert(ss_buf_init(&bw, 512));
        assert(ss_buf_init(&bo, 64));
        build_2022_tcp_request(info, psk, salt2, (uint64_t)time(nullptr) - 120,
                               &target, 16, nullptr, 0, nullptr, 0, &bw);
        ss_aead_stream_t ts = {};
        assert(ss_aead_stream_init(&ts, &crypto));
        assert(ss_aead_stream_decrypt(&ts, &bw, &bo, &replay) == SS_CRYPTO_BAD_TIME);
        ss_aead_stream_free(&ts);
        ss_buf_free(&bw);
        ss_buf_free(&bo);
    }

    /* Zero initial payload AND zero padding rejected */
    {
        uint8_t salt3[32] = {};
        assert(RAND_bytes(salt3, (int)info->salt_len) == 1);
        ss_buf_t bw = {}, bo = {};
        assert(ss_buf_init(&bw, 512));
        assert(ss_buf_init(&bo, 64));
        build_2022_tcp_request(info, psk, salt3, (uint64_t)time(nullptr),
                               &target, 0, nullptr, 0, nullptr, 0, &bw);
        ss_aead_stream_t ts = {};
        assert(ss_aead_stream_init(&ts, &crypto));
        assert(ss_aead_stream_decrypt(&ts, &bw, &bo, &replay) == SS_CRYPTO_BAD_HDR);
        ss_aead_stream_free(&ts);
        ss_buf_free(&bw);
        ss_buf_free(&bo);
    }

    /* UDP client decrypt + server encrypt */
    {
        uint8_t csid[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
        uint8_t ssid[8] = { 9, 8, 7, 6, 5, 4, 3, 2 };
        uint8_t pkt[2'048] = {}, dec_payload[512] = {}, resp_pkt[2'048] = {};
        const char *umsg = "SIP022 UDP packet test";
        size_t pkt_len = build_2022_udp_client_pkt(info, psk, csid, 42,
                                                   (uint64_t)time(nullptr), 33,
                                                   &target, (const uint8_t *)umsg, strlen(umsg),
                                                   pkt, sizeof(pkt));
        ss_udp2022_meta_t meta = {};
        size_t plen = 0;
        assert(ss_aead2022_udp_decrypt_client(&crypto, pkt, pkt_len, &meta,
                                              dec_payload, sizeof(dec_payload), &plen) == SS_CRYPTO_OK);
        assert(memcmp(meta.client_session_id, csid, 8) == 0 && meta.packet_id == 42);
        assert(plen == strlen(umsg) && memcmp(dec_payload, umsg, plen) == 0);

        size_t old_len = build_2022_udp_client_pkt(info, psk, csid, 43,
                                                   (uint64_t)time(nullptr) - 60, 10,
                                                   &target, (const uint8_t *)umsg, strlen(umsg),
                                                   pkt, sizeof(pkt));
        assert(ss_aead2022_udp_decrypt_client(&crypto, pkt, old_len, &meta,
                                              dec_payload, sizeof(dec_payload), &plen) == SS_CRYPTO_BAD_TIME);

        size_t rlen = 0;
        assert(ss_aead2022_udp_encrypt_server(&crypto, ssid, 7, csid,
                                              &target, (const uint8_t *)umsg, strlen(umsg),
                                              resp_pkt, sizeof(resp_pkt), &rlen) == SS_CRYPTO_OK);
        assert(rlen > 32);
    }

    free(resp_plain);
    free(wcopy);
    free(extra);
    ss_buf_free(&feed);
    ss_buf_free(&wire);
    ss_buf_free(&plain_out);
    ss_buf_free(&resp_wire);
    ss_aead_stream_free(&srv_s);
    ss_replay_free(&replay);
    ss_crypto_clear(&crypto);
}

static void test_addr_codec(void) {
    uint8_t wire[300] = {};
    size_t written = 0, consumed = 0;
    ss_addr_t in = {}, out = {};

    in = (ss_addr_t){ .atyp = SS_ATYP_IPV4, .port = 443 };
    assert(inet_pton(AF_INET, "203.0.113.42", &in.host.ipv4) == 1);
    assert(ss_addr_serialize(&in, wire, sizeof(wire), &written) && written == 7);
    assert(ss_addr_parse(wire, written, &out, &consumed) == SS_ADDR_OK && consumed == 7);
    assert(out.atyp == SS_ATYP_IPV4 && out.port == 443);

    in = (ss_addr_t){ .atyp = SS_ATYP_DOMAIN, .domain_len = 11, .port = 8443 };
    strcpy(in.host.domain, "example.org");
    assert(ss_addr_serialize(&in, wire, sizeof(wire), &written));
    assert(ss_addr_parse(wire, written, &out, &consumed) == SS_ADDR_OK);
    assert(strcmp(out.host.domain, "example.org") == 0 && out.port == 8443);

    in = (ss_addr_t){ .atyp = SS_ATYP_IPV6, .port = 53 };
    assert(inet_pton(AF_INET6, "2001:db8::1", &in.host.ipv6) == 1);
    assert(ss_addr_serialize(&in, wire, sizeof(wire), &written) && written == 19);
    assert(ss_addr_parse(wire, written, &out, &consumed) == SS_ADDR_OK && consumed == 19);
    assert(out.atyp == SS_ATYP_IPV6 && out.port == 53);
    assert(memcmp(&out.host.ipv6, &in.host.ipv6, 16) == 0);

    printf("[PASS] test_addr_codec\n");
}

static void test_replay_rotation(void) {
    ss_replay_filter_t f = {};
    assert(ss_replay_init_custom(&f, 14, 20));

    uint8_t s0[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    assert(!ss_replay_check_and_add(&f, s0, sizeof(s0)));
    assert(ss_replay_check(&f, s0, sizeof(s0)));

    for (uint32_t i = 1; i <= 20; i++) {
        uint8_t s[16] = {};
        memcpy(s, &i, sizeof(i));
        ss_replay_add(&f, s, sizeof(s));
    }
    assert(ss_replay_check(&f, s0, sizeof(s0)));

    for (uint32_t i = 100; i < 125; i++) {
        uint8_t s[16] = {};
        memcpy(s, &i, sizeof(i));
        ss_replay_add(&f, s, sizeof(s));
    }
    assert(!ss_replay_check(&f, s0, sizeof(s0)));

    ss_replay_free(&f);
    printf("[PASS] test_replay_rotation\n");
}

static void test_config_json(void) {
    const char *tmp_path = "/tmp/ss_c23_test_config.json";
    FILE *fp = fopen(tmp_path, "wb");
    assert(fp != nullptr);
    fputs("{\n"
          "  \"server\": \"::\",\n"
          "  \"server_port\": 9443,\n"
          "  \"password\": \"SltovJBRjzfjux/H+sIZdA==\",\n"
          "  \"method\": \"2022-blake3-aes-128-gcm\",\n"
          "  \"timeout\": 120,\n"
          "  \"mode\": \"tcp_and_udp\",\n"
          "  \"ipv6_first\": true,\n"
          "  \"unknown_obj\": {\"a\": [1, true, null, \"x\"]}\n"
          "}\n", fp);
    fclose(fp);

    ss_config_t cfg = {};
    ss_config_init_defaults(&cfg);
    assert(ss_config_load_json_file(&cfg, tmp_path));
    assert(ss_config_finalize(&cfg));
    unlink(tmp_path);

    assert(cfg.num_servers == 1);
    assert(strcmp(cfg.servers[0].server, "::") == 0);
    assert(cfg.servers[0].server_port == 9443);
    assert(strcmp(cfg.servers[0].method, "2022-blake3-aes-128-gcm") == 0);
    assert(cfg.servers[0].enable_tcp && cfg.servers[0].enable_udp && cfg.ipv6_first);
    ss_config_clear(&cfg);

    /* Multi-port via port_password (placed BEFORE server/method/mode to test order-independence) */
    const char *pp_path = "/tmp/ss_c23_test_port_password.json";
    fp = fopen(pp_path, "wb");
    assert(fp != nullptr);
    fputs("{\n"
          "  \"port_password\": {\n"
          "    \"8388\": \"SltovJBRjzfjux/H+sIZdA==\",\n"
          "    \"8389\": \"xIvhoe0OugfqiUyp59SgIg==\"\n"
          "  },\n"
          "  \"server\": \"::\",\n"
          "  \"method\": \"2022-blake3-aes-128-gcm\",\n"
          "  \"mode\": \"tcp_and_udp\",\n"
          "  \"timeout\": 180\n"
          "}\n", fp);
    fclose(fp);

    ss_config_init_defaults(&cfg);
    assert(ss_config_load_json_file(&cfg, pp_path));
    assert(ss_config_finalize(&cfg));
    unlink(pp_path);

    assert(cfg.num_servers == 2);
    assert(cfg.servers[0].server_port == 8388 && cfg.servers[1].server_port == 8389);
    assert(strcmp(cfg.servers[0].method, "2022-blake3-aes-128-gcm") == 0);
    assert(strcmp(cfg.servers[1].method, "2022-blake3-aes-128-gcm") == 0);
    assert(cfg.servers[0].enable_tcp && cfg.servers[0].enable_udp && cfg.servers[0].timeout == 180);
    assert(cfg.servers[1].enable_tcp && cfg.servers[1].enable_udp && cfg.servers[1].timeout == 180);
    ss_config_clear(&cfg);

    /* Multi-port via servers[] with heterogeneous ciphers, bind addresses, and modes */
    const char *sv_path = "/tmp/ss_c23_test_servers.json";
    fp = fopen(sv_path, "wb");
    assert(fp != nullptr);
    fputs("{\n"
          "  \"server\": \"::\",\n"
          "  \"mode\": \"tcp_and_udp\",\n"
          "  \"timeout\": 240,\n"
          "  \"servers\": [\n"
          "    {\"server_port\": 9001, \"password\": \"SltovJBRjzfjux/H+sIZdA==\", \"method\": \"2022-blake3-aes-128-gcm\"},\n"
          "    {\"server\": \"0.0.0.0\", \"server_port\": 9002, \"password\": \"u9V5Y7xP2kQ8mN1zR4tW6cB3fH0jL9aD2eG5sK8vX1M=\", \"method\": \"2022-blake3-aes-256-gcm\", \"mode\": \"tcp_only\", \"timeout\": 60}\n"
          "  ]\n"
          "}\n", fp);
    fclose(fp);

    ss_config_init_defaults(&cfg);
    assert(ss_config_load_json_file(&cfg, sv_path));
    assert(ss_config_finalize(&cfg));
    unlink(sv_path);

    assert(cfg.num_servers == 2);
    assert(strcmp(cfg.servers[0].server, "::") == 0 && cfg.servers[0].server_port == 9001);
    assert(cfg.servers[0].enable_tcp && cfg.servers[0].enable_udp && cfg.servers[0].timeout == 240);
    assert(strcmp(cfg.servers[1].server, "0.0.0.0") == 0 && cfg.servers[1].server_port == 9002);
    assert(cfg.servers[1].enable_tcp && !cfg.servers[1].enable_udp && cfg.servers[1].timeout == 60);
    ss_config_clear(&cfg);

    /* Reject duplicate ports */
    const char *dup_path = "/tmp/ss_c23_test_dup.json";
    fp = fopen(dup_path, "wb");
    assert(fp != nullptr);
    fputs("{\"servers\": [{\"server_port\": 8388, \"password\": \"a\"}, {\"server_port\": 8388, \"password\": \"b\"}]}\n", fp);
    fclose(fp);

    ss_config_init_defaults(&cfg);
    assert(ss_config_load_json_file(&cfg, dup_path));
    assert(!ss_config_finalize(&cfg));
    unlink(dup_path);
    ss_config_clear(&cfg);

    /* Reject combining port_password and servers */
    const char *mix_path = "/tmp/ss_c23_test_mix.json";
    fp = fopen(mix_path, "wb");
    assert(fp != nullptr);
    fputs("{\"port_password\": {\"8388\": \"a\"}, \"servers\": [{\"server_port\": 8389, \"password\": \"b\"}]}\n", fp);
    fclose(fp);

    ss_config_init_defaults(&cfg);
    assert(!ss_config_load_json_file(&cfg, mix_path));
    unlink(mix_path);
    ss_config_clear(&cfg);

    printf("[PASS] test_config_json (single-port, port_password, servers[], validation)\n");
}

static void test_client_stream_and_udp(void) {
    const char *methods[] = {
        "2022-blake3-aes-128-gcm",
        "2022-blake3-aes-256-gcm",
        "2022-blake3-chacha20-poly1305",
        "aes-256-gcm",
        "chacha20-ietf-poly1305",
    };

    for (size_t i = 0; i < sizeof(methods) / sizeof(methods[0]); i++) {
        const ss_cipher_info_t *info = ss_cipher_find(methods[i]);
        assert(info != nullptr);

        char pw[64] = {};
        if (info->is_aead2022) {
            uint8_t raw[32] = {};
            assert(RAND_bytes(raw, (int)info->key_len) == 1);
            assert(ss_base64_encode(raw, info->key_len, pw, sizeof(pw), nullptr));
        } else {
            snprintf(pw, sizeof(pw), "client-test-pw-%zu", i);
        }

        ss_crypto_t crypto = {};
        assert(ss_crypto_init(&crypto, methods[i], pw));

        ss_replay_filter_t srv_replay = {}, cli_replay = {};
        assert(ss_replay_init_custom(&srv_replay, 14, 1'000));
        assert(ss_replay_init_custom(&cli_replay, 14, 1'000));

        /* TCP client <-> server round-trip (initial empty + multi-chunk payload) */
        ss_client_stream_t cs = {};
        ss_aead_stream_t ss = {};
        assert(ss_client_stream_init(&cs, &crypto));
        assert(ss_aead_stream_init(&ss, &crypto));

        ss_addr_t target = { .atyp = SS_ATYP_DOMAIN, .port = 8443 };
        strcpy(target.host.domain, "client-test.example");
        target.domain_len = (uint8_t)strlen(target.host.domain);

        ss_buf_t c2s = {}, s_plain = {}, s2c = {}, c_plain = {};
        assert(ss_buf_init(&c2s, 4096));
        assert(ss_buf_init(&s_plain, 4096));
        assert(ss_buf_init(&s2c, 4096));
        assert(ss_buf_init(&c_plain, 4096));

        /* Empty initial payload (tests SIP022 mandatory padding & server-speaks-first) */
        assert(ss_client_stream_encrypt_init(&cs, &target, nullptr, 0, &c2s) == SS_CRYPTO_OK);

        static constexpr size_t PAYLOAD_LEN = 90'000;
        uint8_t *payload = malloc(PAYLOAD_LEN);
        assert(payload != nullptr);
        for (size_t k = 0; k < PAYLOAD_LEN; k++) payload[k] = (uint8_t)((k * 41 + 7) & 0xFFU);
        assert(ss_client_stream_encrypt(&cs, payload, PAYLOAD_LEN, &c2s) == SS_CRYPTO_OK);

        assert(ss_aead_stream_decrypt(&ss, &c2s, &s_plain, &srv_replay) == SS_CRYPTO_OK);
        if (info->is_aead2022) {
            assert(ss.has_2022_target);
            assert(ss.target_2022.atyp == SS_ATYP_DOMAIN && ss.target_2022.port == 8443);
            assert(strcmp(ss.target_2022.host.domain, "client-test.example") == 0);
            assert(ss_buf_len(&s_plain) == PAYLOAD_LEN);
            assert(memcmp(ss_buf_read_ptr(&s_plain), payload, PAYLOAD_LEN) == 0);
        } else {
            ss_addr_t parsed = {};
            size_t consumed = 0;
            assert(ss_addr_parse(ss_buf_read_ptr(&s_plain), ss_buf_len(&s_plain), &parsed, &consumed) == SS_ADDR_OK);
            assert(parsed.atyp == SS_ATYP_DOMAIN && parsed.port == 8443);
            assert(ss_buf_len(&s_plain) - consumed == PAYLOAD_LEN);
            assert(memcmp(ss_buf_read_ptr(&s_plain) + consumed, payload, PAYLOAD_LEN) == 0);
        }

        /* Server -> client response round-trip */
        assert(ss_aead_stream_encrypt(&ss, payload, PAYLOAD_LEN, &s2c) == SS_CRYPTO_OK);
        assert(ss_client_stream_decrypt(&cs, &s2c, &c_plain, &cli_replay) == SS_CRYPTO_OK);
        assert(ss_buf_len(&c_plain) == PAYLOAD_LEN);
        assert(memcmp(ss_buf_read_ptr(&c_plain), payload, PAYLOAD_LEN) == 0);

        /* SIP022: request_salt mismatch in server response must be rejected */
        if (info->is_aead2022) {
            ss_client_stream_t cs_bad = {};
            assert(ss_client_stream_init(&cs_bad, &crypto));
            ss_buf_t dummy = {}, bad_resp = {}, bad_plain = {};
            assert(ss_buf_init(&dummy, 256));
            assert(ss_buf_init(&bad_resp, 256));
            assert(ss_buf_init(&bad_plain, 256));
            assert(ss_client_stream_encrypt_init(&cs_bad, &target, (const uint8_t *)"hi", 2, &dummy) == SS_CRYPTO_OK);
            /* Server encrypts with ss's dec_salt (which differs from cs_bad.req_salt) */
            ss_aead_stream_t ss2 = {};
            assert(ss_aead_stream_init(&ss2, &crypto));
            memcpy(ss2.dec_salt, ss.dec_salt, info->salt_len);
            ss2.salt_verified = true;
            assert(ss_aead_stream_encrypt(&ss2, (const uint8_t *)"resp", 4, &bad_resp) == SS_CRYPTO_OK);
            assert(ss_client_stream_decrypt(&cs_bad, &bad_resp, &bad_plain, nullptr) == SS_CRYPTO_BAD_HDR);
            ss_aead_stream_free(&ss2);
            ss_client_stream_free(&cs_bad);
            ss_buf_free(&dummy);
            ss_buf_free(&bad_resp);
            ss_buf_free(&bad_plain);
        }

        free(payload);
        ss_buf_free(&c2s);
        ss_buf_free(&s_plain);
        ss_buf_free(&s2c);
        ss_buf_free(&c_plain);
        ss_aead_stream_free(&ss);
        ss_client_stream_free(&cs);

        /* SIP022 UDP client <-> server round-trip */
        if (info->is_aead2022) {
            uint8_t csid[8] = {}, ssid[8] = {}, wrong_csid[8] = {};
            assert(RAND_bytes(csid, 8) == 1);
            assert(RAND_bytes(ssid, 8) == 1);
            memcpy(wrong_csid, csid, 8);
            wrong_csid[0] ^= 0xFFU;

            uint8_t pkt[1024] = {}, dec[512] = {};
            size_t pkt_len = 0, dec_len = 0;
            const char *msg = "hello-sip022-client-udp";
            assert(ss_aead2022_udp_encrypt_client(&crypto, csid, 42, &target,
                                                  (const uint8_t *)msg, strlen(msg),
                                                  pkt, sizeof(pkt), &pkt_len) == SS_CRYPTO_OK);

            ss_udp2022_meta_t srv_meta = {};
            assert(ss_aead2022_udp_decrypt_client(&crypto, pkt, pkt_len, &srv_meta,
                                                  dec, sizeof(dec), &dec_len) == SS_CRYPTO_OK);
            assert(memcmp(srv_meta.client_session_id, csid, 8) == 0);
            assert(srv_meta.packet_id == 42);
            assert(dec_len == strlen(msg) && memcmp(dec, msg, dec_len) == 0);

            size_t resp_len = 0;
            assert(ss_aead2022_udp_encrypt_server(&crypto, ssid, 99, csid, &target,
                                                  (const uint8_t *)msg, strlen(msg),
                                                  pkt, sizeof(pkt), &resp_len) == SS_CRYPTO_OK);

            ss_udp2022_resp_meta_t cli_meta = {};
            assert(ss_aead2022_udp_decrypt_server(&crypto, csid, pkt, resp_len, &cli_meta,
                                                  dec, sizeof(dec), &dec_len) == SS_CRYPTO_OK);
            assert(memcmp(cli_meta.server_session_id, ssid, 8) == 0);
            assert(cli_meta.packet_id == 99);
            assert(dec_len == strlen(msg) && memcmp(dec, msg, dec_len) == 0);

            /* Wrong client_session_id must be rejected */
            assert(ss_aead2022_udp_decrypt_server(&crypto, wrong_csid, pkt, resp_len, &cli_meta,
                                                  dec, sizeof(dec), &dec_len) == SS_CRYPTO_BAD_HDR);
        }

        ss_replay_free(&srv_replay);
        ss_replay_free(&cli_replay);
        ss_crypto_clear(&crypto);
    }

    printf("[PASS] test_client_stream_and_udp (SIP022 + AEAD-2017 TCP & UDP round-trips)\n");
}

static void test_client_config_and_sysproxy(void) {
    char host[64] = {};
    ss_sysproxy_normalize_host("0.0.0.0", host, sizeof(host));
    assert(strcmp(host, "127.0.0.1") == 0);
    ss_sysproxy_normalize_host("::", host, sizeof(host));
    assert(strcmp(host, "127.0.0.1") == 0);
    ss_sysproxy_normalize_host("[::1]", host, sizeof(host));
    assert(strcmp(host, "::1") == 0);

    ss_sysproxy_backend_t b = SS_PROXY_BACKEND_AUTO;
    assert(ss_sysproxy_parse_backend("gnome", &b) && b == SS_PROXY_BACKEND_GNOME);
    assert(ss_sysproxy_parse_backend("nm", &b) && b == SS_PROXY_BACKEND_NM);
    assert(ss_sysproxy_parse_backend("macos", &b) && b == SS_PROXY_BACKEND_MACOS);
    assert(!ss_sysproxy_parse_backend("invalid", &b));

    const char *path = "/tmp/ss_c23_test_client.json";
    FILE *fp = fopen(path, "wb");
    assert(fp != nullptr);
    fputs("{\n"
          "  \"server\": \"2001:db8::1\",\n"
          "  \"server_port\": 8388,\n"
          "  \"password\": \"u9V5Y7xP2kQ8mN1zR4tW6cB3fH0jL9aD2eG5sK8vX1M=\",\n"
          "  \"method\": \"2022-blake3-aes-256-gcm\",\n"
          "  \"local_address\": \"127.0.0.1\",\n"
          "  \"local_port\": 1080,\n"
          "  \"http_port\": 1081,\n"
          "  \"mode\": \"tcp_and_udp\",\n"
          "  \"sys_proxy\": true,\n"
          "  \"proxy_service\": \"Wi-Fi\"\n"
          "}\n", fp);
    fclose(fp);

    ss_client_cfg_t cfg = {};
    char *argv[] = { (char *)"ss-local", (char *)"-c", (char *)path, (char *)"-l", (char *)"2080" };
    assert(ss_client_cfg_parse_args(&cfg, 5, argv) == SS_CFG_OK);
    assert(cfg.action == SS_CLIENT_ACTION_RUN);
    assert(strcmp(cfg.server, "2001:db8::1") == 0);
    assert(cfg.server_port == 8388);
    assert(cfg.local_port == 2080); /* CLI overrides JSON */
    assert(cfg.http_port == 1081);
    assert(cfg.enable_udp);
    assert(cfg.sys_proxy);
    assert(strcmp(cfg.proxy_service, "Wi-Fi") == 0);
    ss_client_cfg_clear(&cfg);
    unlink(path);

    /* Standalone proxy control requires no -s/-k */
    char *argv_off[] = { (char *)"ss-local", (char *)"--sys-proxy-off", (char *)"--proxy-service", (char *)"Wi-Fi" };
    assert(ss_client_cfg_parse_args(&cfg, 4, argv_off) == SS_CFG_OK);
    assert(cfg.action == SS_CLIENT_ACTION_PROXY_OFF);
    assert(strcmp(cfg.proxy_service, "Wi-Fi") == 0);
    ss_client_cfg_clear(&cfg);

    printf("[PASS] test_client_config_and_sysproxy\n");
}

int main(void) {
    test_blake3_official_vectors();
    test_xchacha20_official_vectors();
    test_base64();
    test_udp_sliding_window();
    test_evp_bytes_to_key();
    test_hkdf_sha1_rfc5869();

    const char *methods_2017[] = {
        "aes-128-gcm",
        "aes-192-gcm",
        "aes-256-gcm",
        "chacha20-ietf-poly1305",
    };
    for (size_t i = 0; i < sizeof(methods_2017) / sizeof(methods_2017[0]); i++) {
        test_aead2017_for_method(methods_2017[i]);
        printf("[PASS] test_aead2017_%s\n", methods_2017[i]);
    }

    const char *methods_2022[] = {
        "2022-blake3-aes-128-gcm",
        "2022-blake3-aes-256-gcm",
        "2022-blake3-chacha20-poly1305",
    };
    for (size_t i = 0; i < sizeof(methods_2022) / sizeof(methods_2022[0]); i++) {
        test_sip022_for_method(methods_2022[i]);
        printf("[PASS] test_sip022_%s\n", methods_2022[i]);
    }

    test_addr_codec();
    test_replay_rotation();
    test_config_json();
    test_client_stream_and_udp();
    test_client_config_and_sysproxy();

    printf("All C23 unit tests passed!\n");
    return 0;
}
