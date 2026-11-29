#include "replay.h"

#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <stdlib.h>
#include <string.h>

static constexpr unsigned SS_REPLAY_DEFAULT_BITS_POW2   = 23; /* 1 MiB per half */
static constexpr size_t   SS_REPLAY_DEFAULT_MAX_ENTRIES = 200'000;
static constexpr unsigned SS_REPLAY_NUM_HASHES          = 7;

[[nodiscard]] static inline uint64_t rotl64(uint64_t x, unsigned b) {
    return (x << b) | (x >> (64U - b));
}

[[nodiscard]] static inline uint64_t u8to64_le(const uint8_t *p) {
    return ((uint64_t)p[0])       | ((uint64_t)p[1] << 8)  |
           ((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

static inline void sipround(uint64_t *v0, uint64_t *v1, uint64_t *v2, uint64_t *v3) {
    *v0 += *v1; *v1 = rotl64(*v1, 13); *v1 ^= *v0; *v0 = rotl64(*v0, 32);
    *v2 += *v3; *v3 = rotl64(*v3, 16); *v3 ^= *v2;
    *v0 += *v3; *v3 = rotl64(*v3, 21); *v3 ^= *v0;
    *v2 += *v1; *v1 = rotl64(*v1, 17); *v1 ^= *v2; *v2 = rotl64(*v2, 32);
}

[[nodiscard]] static uint64_t siphash24(const uint8_t *in, size_t inlen, const uint8_t key[static 16]) {
    uint64_t k0 = u8to64_le(key);
    uint64_t k1 = u8to64_le(key + 8);
    uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
    uint64_t v1 = 0x646f72616e646f6dULL ^ k1;
    uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
    uint64_t v3 = 0x7465646279746573ULL ^ k1;

    const uint8_t *end = in + (inlen - (inlen % 8));
    uint64_t b = ((uint64_t)inlen) << 56;

    for (; in != end; in += 8) {
        uint64_t m = u8to64_le(in);
        v3 ^= m;
        sipround(&v0, &v1, &v2, &v3);
        sipround(&v0, &v1, &v2, &v3);
        v0 ^= m;
    }

    switch (inlen & 7U) {
    case 7: b |= ((uint64_t)in[6]) << 48; [[fallthrough]];
    case 6: b |= ((uint64_t)in[5]) << 40; [[fallthrough]];
    case 5: b |= ((uint64_t)in[4]) << 32; [[fallthrough]];
    case 4: b |= ((uint64_t)in[3]) << 24; [[fallthrough]];
    case 3: b |= ((uint64_t)in[2]) << 16; [[fallthrough]];
    case 2: b |= ((uint64_t)in[1]) << 8;  [[fallthrough]];
    case 1: b |= ((uint64_t)in[0]);       [[fallthrough]];
    case 0: break;
    }

    v3 ^= b;
    sipround(&v0, &v1, &v2, &v3);
    sipround(&v0, &v1, &v2, &v3);
    v0 ^= b;

    v2 ^= 0xFFULL;
    sipround(&v0, &v1, &v2, &v3);
    sipround(&v0, &v1, &v2, &v3);
    sipround(&v0, &v1, &v2, &v3);
    sipround(&v0, &v1, &v2, &v3);

    return v0 ^ v1 ^ v2 ^ v3;
}

[[nodiscard]] static inline bool bloom_test(const uint8_t *bits, size_t mask,
                                            uint64_t h1, uint64_t h2) {
    for (unsigned i = 0; i < SS_REPLAY_NUM_HASHES; i++) {
        size_t idx = (size_t)((h1 + (uint64_t)i * h2) & (uint64_t)mask);
        if ((bits[idx >> 3] & (uint8_t)(1U << (idx & 7U))) == 0) {
            return false;
        }
    }
    return true;
}

static inline void bloom_set(uint8_t *bits, size_t mask, uint64_t h1, uint64_t h2) {
    for (unsigned i = 0; i < SS_REPLAY_NUM_HASHES; i++) {
        size_t idx = (size_t)((h1 + (uint64_t)i * h2) & (uint64_t)mask);
        bits[idx >> 3] |= (uint8_t)(1U << (idx & 7U));
    }
}

bool ss_replay_init_custom(ss_replay_filter_t *f, unsigned bits_pow2, size_t max_entries) {
    if (f == nullptr || bits_pow2 < 10 || bits_pow2 > 28 || max_entries == 0) {
        return false;
    }
    *f = (ss_replay_filter_t){};

    size_t num_bits = (size_t)1U << bits_pow2;
    f->bit_mask = num_bits - 1;
    f->byte_len = num_bits / 8;
    f->max_entries = max_entries;

    if (RAND_bytes(f->key1, sizeof(f->key1)) != 1 ||
        RAND_bytes(f->key2, sizeof(f->key2)) != 1) {
        return false;
    }

    f->cur = calloc(1, f->byte_len);
    f->prev = calloc(1, f->byte_len);
    if (f->cur == nullptr || f->prev == nullptr) {
        ss_replay_free(f);
        return false;
    }
    return true;
}

bool ss_replay_init(ss_replay_filter_t *f) {
    return ss_replay_init_custom(f, SS_REPLAY_DEFAULT_BITS_POW2, SS_REPLAY_DEFAULT_MAX_ENTRIES);
}

void ss_replay_free(ss_replay_filter_t *f) {
    if (f == nullptr) {
        return;
    }
    free(f->cur);
    free(f->prev);
    OPENSSL_cleanse(f->key1, sizeof(f->key1));
    OPENSSL_cleanse(f->key2, sizeof(f->key2));
    *f = (ss_replay_filter_t){};
}

bool ss_replay_check(const ss_replay_filter_t *f, const uint8_t *salt, size_t len) {
    if (f == nullptr || f->cur == nullptr || salt == nullptr || len == 0) {
        return false;
    }
    uint64_t h1 = siphash24(salt, len, f->key1);
    uint64_t h2 = siphash24(salt, len, f->key2);
    return bloom_test(f->cur, f->bit_mask, h1, h2) ||
           bloom_test(f->prev, f->bit_mask, h1, h2);
}

void ss_replay_add(ss_replay_filter_t *f, const uint8_t *salt, size_t len) {
    if (f == nullptr || f->cur == nullptr || salt == nullptr || len == 0) {
        return;
    }
    if (f->cur_entries >= f->max_entries) {
        uint8_t *tmp = f->prev;
        f->prev = f->cur;
        f->cur = tmp;
        memset(f->cur, 0, f->byte_len);
        f->cur_entries = 0;
    }
    uint64_t h1 = siphash24(salt, len, f->key1);
    uint64_t h2 = siphash24(salt, len, f->key2);
    bloom_set(f->cur, f->bit_mask, h1, h2);
    f->cur_entries++;
}

bool ss_replay_check_and_add(ss_replay_filter_t *f, const uint8_t *salt, size_t len) {
    if (f == nullptr || f->cur == nullptr || salt == nullptr || len == 0) {
        return false;
    }
    uint64_t h1 = siphash24(salt, len, f->key1);
    uint64_t h2 = siphash24(salt, len, f->key2);
    if (bloom_test(f->cur, f->bit_mask, h1, h2) ||
        bloom_test(f->prev, f->bit_mask, h1, h2)) {
        return true;
    }
    if (f->cur_entries >= f->max_entries) {
        uint8_t *tmp = f->prev;
        f->prev = f->cur;
        f->cur = tmp;
        memset(f->cur, 0, f->byte_len);
        f->cur_entries = 0;
    }
    bloom_set(f->cur, f->bit_mask, h1, h2);
    f->cur_entries++;
    return false;
}

void ss_udp_window_init(ss_udp_window_t *w) {
    if (w != nullptr) {
        *w = (ss_udp_window_t){};
    }
}

bool ss_udp_window_is_replay(ss_udp_window_t *w, uint64_t packet_id) {
    if (w == nullptr) {
        return false;
    }

    if (!w->initialized) {
        memset(w->bitmap, 0, sizeof(w->bitmap));
        w->max_id = packet_id;
        w->bitmap[0] = 1ULL;
        w->initialized = true;
        return false;
    }

    if (packet_id > w->max_id) {
        uint64_t shift = packet_id - w->max_id;
        if (shift >= SS_UDP_WINDOW_BITS) {
            memset(w->bitmap, 0, sizeof(w->bitmap));
        } else {
            size_t word_shift = (size_t)(shift / 64);
            unsigned bit_shift = (unsigned)(shift % 64);
            for (size_t i = SS_UDP_WINDOW_WORDS; i-- > 0;) {
                uint64_t v = 0;
                if (i >= word_shift) {
                    v = w->bitmap[i - word_shift] << bit_shift;
                    if (bit_shift != 0 && i > word_shift) {
                        v |= w->bitmap[i - word_shift - 1] >> (64U - bit_shift);
                    }
                }
                w->bitmap[i] = v;
            }
        }
        w->max_id = packet_id;
        w->bitmap[0] |= 1ULL;
        return false;
    }

    uint64_t diff = w->max_id - packet_id;
    if (diff >= SS_UDP_WINDOW_BITS) {
        return true;
    }
    size_t word_idx = (size_t)(diff / 64);
    unsigned bit_idx = (unsigned)(diff % 64);
    uint64_t mask = 1ULL << bit_idx;
    if ((w->bitmap[word_idx] & mask) != 0) {
        return true;
    }
    w->bitmap[word_idx] |= mask;
    return false;
}
