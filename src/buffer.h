#ifndef SS_BUFFER_H
#define SS_BUFFER_H

#include <stddef.h>
#include <stdint.h>

static constexpr size_t SS_BUF_HIGH_WATER = 256 * 1024;
static constexpr size_t SS_BUF_LOW_WATER  = 128 * 1024;
static constexpr size_t SS_BUF_MAX_CAP    = 4 * 1024 * 1024;

typedef struct {
    uint8_t *data;
    size_t cap;
    size_t head;
    size_t tail;
} ss_buf_t;

[[nodiscard]] bool ss_buf_init(ss_buf_t *b, size_t initial_cap);
void ss_buf_free(ss_buf_t *b);
void ss_buf_reset(ss_buf_t *b);

[[nodiscard]] static inline size_t ss_buf_len(const ss_buf_t *b) {
    return b->tail - b->head;
}

[[nodiscard]] static inline const uint8_t *ss_buf_read_ptr(const ss_buf_t *b) {
    return b->data + b->head;
}

[[nodiscard]] static inline uint8_t *ss_buf_write_ptr(ss_buf_t *b) {
    return b->data + b->tail;
}

[[nodiscard]] static inline size_t ss_buf_writable(const ss_buf_t *b) {
    return b->cap - b->tail;
}

[[nodiscard]] bool ss_buf_reserve(ss_buf_t *b, size_t extra);
[[nodiscard]] bool ss_buf_append(ss_buf_t *b, const void *src, size_t len);
void ss_buf_commit(ss_buf_t *b, size_t n);
void ss_buf_consume(ss_buf_t *b, size_t n);

#endif /* SS_BUFFER_H */
