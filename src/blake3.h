#ifndef SS_BLAKE3_H
#define SS_BLAKE3_H

#include <stddef.h>
#include <stdint.h>

static constexpr size_t SS_BLAKE3_OUT_LEN   = 32;
static constexpr size_t SS_BLAKE3_KEY_LEN   = 32;
static constexpr size_t SS_BLAKE3_BLOCK_LEN = 64;
static constexpr size_t SS_BLAKE3_CHUNK_LEN = 1'024;

typedef struct {
    uint32_t cv[8];
    uint64_t chunk_counter;
    uint8_t buf[SS_BLAKE3_BLOCK_LEN];
    uint8_t buf_len;
    uint8_t blocks_compressed;
    uint8_t flags;
} ss_blake3_chunk_state_t;

typedef struct {
    ss_blake3_chunk_state_t chunk;
    uint32_t key_words[8];
    uint32_t cv_stack[54][8];
    uint8_t cv_stack_len;
    uint8_t flags;
} ss_blake3_hasher_t;

void ss_blake3_init(ss_blake3_hasher_t *self);
void ss_blake3_init_keyed(ss_blake3_hasher_t *self, const uint8_t key[static SS_BLAKE3_KEY_LEN]);
void ss_blake3_init_derive_key(ss_blake3_hasher_t *self, const char *context);
void ss_blake3_init_derive_key_raw(ss_blake3_hasher_t *self, const void *context, size_t context_len);
void ss_blake3_update(ss_blake3_hasher_t *self, const void *input, size_t input_len);
void ss_blake3_finalize(const ss_blake3_hasher_t *self, uint8_t *out, size_t out_len);

void ss_blake3_hash(const void *input, size_t input_len, uint8_t *out, size_t out_len);
void ss_blake3_derive_key(const char *context,
                          const void *key_material, size_t km_len,
                          uint8_t *out, size_t out_len);

#endif /* SS_BLAKE3_H */
