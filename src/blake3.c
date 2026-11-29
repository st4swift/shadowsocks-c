#include "blake3.h"

#include <openssl/crypto.h>
#include <string.h>

typedef enum : uint8_t {
    B3_CHUNK_START         = 1U << 0,
    B3_CHUNK_END           = 1U << 1,
    B3_PARENT              = 1U << 2,
    B3_ROOT                = 1U << 3,
    B3_KEYED_HASH          = 1U << 4,
    B3_DERIVE_KEY_CONTEXT  = 1U << 5,
    B3_DERIVE_KEY_MATERIAL = 1U << 6,
} b3_flag_t;

static constexpr uint32_t B3_IV[8] = {
    0x6A09E667U, 0xBB67AE85U, 0x3C6EF372U, 0xA54FF53AU,
    0x510E527FU, 0x9B05688CU, 0x1F83D9ABU, 0x5BE0CD19U,
};

static constexpr uint8_t B3_MSG_PERMUTATION[16] = {
    2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8,
};

[[nodiscard]] static inline uint32_t rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32U - n));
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

static inline void g(uint32_t state[static 16], size_t a, size_t b, size_t c, size_t d,
                     uint32_t mx, uint32_t my) {
    state[a] = state[a] + state[b] + mx;
    state[d] = rotr32(state[d] ^ state[a], 16);
    state[c] = state[c] + state[d];
    state[b] = rotr32(state[b] ^ state[c], 12);
    state[a] = state[a] + state[b] + my;
    state[d] = rotr32(state[d] ^ state[a], 8);
    state[c] = state[c] + state[d];
    state[b] = rotr32(state[b] ^ state[c], 7);
}

static void b3_round(uint32_t state[static 16], const uint32_t m[static 16]) {
    g(state, 0, 4,  8, 12, m[0],  m[1]);
    g(state, 1, 5,  9, 13, m[2],  m[3]);
    g(state, 2, 6, 10, 14, m[4],  m[5]);
    g(state, 3, 7, 11, 15, m[6],  m[7]);
    g(state, 0, 5, 10, 15, m[8],  m[9]);
    g(state, 1, 6, 11, 12, m[10], m[11]);
    g(state, 2, 7,  8, 13, m[12], m[13]);
    g(state, 3, 4,  9, 14, m[14], m[15]);
}

static void b3_permute(uint32_t m[static 16]) {
    uint32_t permuted[16] = {};
    for (size_t i = 0; i < 16; i++) {
        permuted[i] = m[B3_MSG_PERMUTATION[i]];
    }
    memcpy(m, permuted, sizeof(permuted));
}

static void b3_compress(const uint32_t cv[static 8],
                        const uint32_t block_words[static 16],
                        uint64_t counter,
                        uint32_t block_len,
                        uint32_t flags,
                        uint32_t out[static 16]) {
    uint32_t state[16] = {
        cv[0], cv[1], cv[2], cv[3],
        cv[4], cv[5], cv[6], cv[7],
        B3_IV[0], B3_IV[1], B3_IV[2], B3_IV[3],
        (uint32_t)(counter & 0xFFFFFFFFULL),
        (uint32_t)(counter >> 32),
        block_len,
        flags,
    };

    uint32_t block[16] = {};
    memcpy(block, block_words, sizeof(block));

    for (int r = 0; r < 7; r++) {
        b3_round(state, block);
        if (r < 6) {
            b3_permute(block);
        }
    }

    for (size_t i = 0; i < 8; i++) {
        state[i] ^= state[i + 8];
        state[i + 8] ^= cv[i];
    }
    memcpy(out, state, sizeof(state));
}

typedef struct {
    uint32_t input_cv[8];
    uint32_t block_words[16];
    uint64_t counter;
    uint32_t block_len;
    uint32_t flags;
} b3_output_t;

static void output_chaining_value(const b3_output_t *o, uint32_t out_cv[static 8]) {
    uint32_t words[16] = {};
    b3_compress(o->input_cv, o->block_words, o->counter, o->block_len, o->flags, words);
    memcpy(out_cv, words, 8 * sizeof(uint32_t));
}

static void output_root_bytes(const b3_output_t *o, uint8_t *out, size_t out_len) {
    uint64_t out_block_counter = 0;
    size_t offset = 0;
    while (offset < out_len) {
        uint32_t words[16] = {};
        b3_compress(o->input_cv, o->block_words, out_block_counter,
                    o->block_len, o->flags | B3_ROOT, words);
        uint8_t block_bytes[64] = {};
        for (size_t i = 0; i < 16; i++) {
            store_le32(block_bytes + i * 4, words[i]);
        }
        size_t take = out_len - offset;
        if (take > 64) {
            take = 64;
        }
        memcpy(out + offset, block_bytes, take);
        offset += take;
        out_block_counter++;
    }
}

static void chunk_state_init(ss_blake3_chunk_state_t *cs,
                             const uint32_t key_words[static 8],
                             uint64_t chunk_counter,
                             uint8_t flags) {
    *cs = (ss_blake3_chunk_state_t){};
    memcpy(cs->cv, key_words, 8 * sizeof(uint32_t));
    cs->chunk_counter = chunk_counter;
    cs->flags = flags;
}

[[nodiscard]] static size_t chunk_state_len(const ss_blake3_chunk_state_t *cs) {
    return SS_BLAKE3_BLOCK_LEN * (size_t)cs->blocks_compressed + (size_t)cs->buf_len;
}

[[nodiscard]] static uint32_t chunk_state_start_flag(const ss_blake3_chunk_state_t *cs) {
    return (cs->blocks_compressed == 0) ? B3_CHUNK_START : 0U;
}

static void chunk_state_update(ss_blake3_chunk_state_t *cs,
                               const uint8_t *input, size_t input_len) {
    while (input_len > 0) {
        if (cs->buf_len == SS_BLAKE3_BLOCK_LEN) {
            uint32_t block_words[16] = {};
            for (size_t i = 0; i < 16; i++) {
                block_words[i] = load_le32(cs->buf + i * 4);
            }
            uint32_t out[16] = {};
            b3_compress(cs->cv, block_words, cs->chunk_counter,
                        (uint32_t)SS_BLAKE3_BLOCK_LEN,
                        (uint32_t)cs->flags | chunk_state_start_flag(cs),
                        out);
            memcpy(cs->cv, out, 8 * sizeof(uint32_t));
            cs->blocks_compressed++;
            memset(cs->buf, 0, sizeof(cs->buf));
            cs->buf_len = 0;
        }

        size_t want = SS_BLAKE3_BLOCK_LEN - (size_t)cs->buf_len;
        size_t take = (input_len < want) ? input_len : want;
        memcpy(cs->buf + cs->buf_len, input, take);
        cs->buf_len = (uint8_t)(cs->buf_len + take);
        input += take;
        input_len -= take;
    }
}

[[nodiscard]] static b3_output_t chunk_state_output(const ss_blake3_chunk_state_t *cs) {
    b3_output_t o = {};
    memcpy(o.input_cv, cs->cv, 8 * sizeof(uint32_t));
    for (size_t i = 0; i < 16; i++) {
        o.block_words[i] = load_le32(cs->buf + i * 4);
    }
    o.counter = cs->chunk_counter;
    o.block_len = cs->buf_len;
    o.flags = (uint32_t)cs->flags | chunk_state_start_flag(cs) | B3_CHUNK_END;
    return o;
}

[[nodiscard]] static b3_output_t parent_output(const uint32_t left_cv[static 8],
                                               const uint32_t right_cv[static 8],
                                               const uint32_t key_words[static 8],
                                               uint8_t flags) {
    b3_output_t o = {};
    memcpy(o.input_cv, key_words, 8 * sizeof(uint32_t));
    memcpy(o.block_words, left_cv, 8 * sizeof(uint32_t));
    memcpy(o.block_words + 8, right_cv, 8 * sizeof(uint32_t));
    o.block_len = (uint32_t)SS_BLAKE3_BLOCK_LEN;
    o.flags = (uint32_t)flags | B3_PARENT;
    return o;
}

static void hasher_init_internal(ss_blake3_hasher_t *self,
                                 const uint32_t key_words[static 8],
                                 uint8_t flags) {
    chunk_state_init(&self->chunk, key_words, 0, flags);
    memcpy(self->key_words, key_words, 8 * sizeof(uint32_t));
    self->cv_stack_len = 0;
    self->flags = flags;
}

static void hasher_add_chunk_cv(ss_blake3_hasher_t *self,
                                uint32_t new_cv[static 8],
                                uint64_t total_chunks) {
    while ((total_chunks & 1ULL) == 0ULL) {
        self->cv_stack_len--;
        b3_output_t po = parent_output(self->cv_stack[self->cv_stack_len],
                                       new_cv, self->key_words, self->flags);
        output_chaining_value(&po, new_cv);
        total_chunks >>= 1;
    }
    memcpy(self->cv_stack[self->cv_stack_len], new_cv, 8 * sizeof(uint32_t));
    self->cv_stack_len++;
}

void ss_blake3_init(ss_blake3_hasher_t *self) {
    hasher_init_internal(self, B3_IV, 0);
}

void ss_blake3_init_keyed(ss_blake3_hasher_t *self, const uint8_t key[static SS_BLAKE3_KEY_LEN]) {
    uint32_t key_words[8] = {};
    for (size_t i = 0; i < 8; i++) {
        key_words[i] = load_le32(key + i * 4);
    }
    hasher_init_internal(self, key_words, B3_KEYED_HASH);
    OPENSSL_cleanse(key_words, sizeof(key_words));
}

void ss_blake3_init_derive_key_raw(ss_blake3_hasher_t *self,
                                   const void *context, size_t context_len) {
    ss_blake3_hasher_t ctx_hasher = {};
    hasher_init_internal(&ctx_hasher, B3_IV, B3_DERIVE_KEY_CONTEXT);
    ss_blake3_update(&ctx_hasher, context, context_len);

    uint8_t ctx_key[SS_BLAKE3_KEY_LEN] = {};
    ss_blake3_finalize(&ctx_hasher, ctx_key, sizeof(ctx_key));

    uint32_t ctx_key_words[8] = {};
    for (size_t i = 0; i < 8; i++) {
        ctx_key_words[i] = load_le32(ctx_key + i * 4);
    }
    hasher_init_internal(self, ctx_key_words, B3_DERIVE_KEY_MATERIAL);

    OPENSSL_cleanse(ctx_key, sizeof(ctx_key));
    OPENSSL_cleanse(ctx_key_words, sizeof(ctx_key_words));
}

void ss_blake3_init_derive_key(ss_blake3_hasher_t *self, const char *context) {
    ss_blake3_init_derive_key_raw(self, context, strlen(context));
}

void ss_blake3_update(ss_blake3_hasher_t *self, const void *input, size_t input_len) {
    const uint8_t *in = input;
    while (input_len > 0) {
        if (chunk_state_len(&self->chunk) == SS_BLAKE3_CHUNK_LEN) {
            b3_output_t co = chunk_state_output(&self->chunk);
            uint32_t chunk_cv[8] = {};
            output_chaining_value(&co, chunk_cv);
            uint64_t total_chunks = self->chunk.chunk_counter + 1;
            hasher_add_chunk_cv(self, chunk_cv, total_chunks);
            chunk_state_init(&self->chunk, self->key_words, total_chunks, self->flags);
        }

        size_t want = SS_BLAKE3_CHUNK_LEN - chunk_state_len(&self->chunk);
        size_t take = (input_len < want) ? input_len : want;
        chunk_state_update(&self->chunk, in, take);
        in += take;
        input_len -= take;
    }
}

void ss_blake3_finalize(const ss_blake3_hasher_t *self, uint8_t *out, size_t out_len) {
    b3_output_t o = chunk_state_output(&self->chunk);
    size_t parent_nodes_remaining = self->cv_stack_len;
    while (parent_nodes_remaining > 0) {
        parent_nodes_remaining--;
        uint32_t right_cv[8] = {};
        output_chaining_value(&o, right_cv);
        o = parent_output(self->cv_stack[parent_nodes_remaining],
                          right_cv, self->key_words, self->flags);
    }
    output_root_bytes(&o, out, out_len);
}

void ss_blake3_hash(const void *input, size_t input_len, uint8_t *out, size_t out_len) {
    ss_blake3_hasher_t h = {};
    ss_blake3_init(&h);
    ss_blake3_update(&h, input, input_len);
    ss_blake3_finalize(&h, out, out_len);
}

void ss_blake3_derive_key(const char *context,
                          const void *key_material, size_t km_len,
                          uint8_t *out, size_t out_len) {
    ss_blake3_hasher_t h = {};
    ss_blake3_init_derive_key(&h, context);
    ss_blake3_update(&h, key_material, km_len);
    ss_blake3_finalize(&h, out, out_len);
    OPENSSL_cleanse(&h, sizeof(h));
}
