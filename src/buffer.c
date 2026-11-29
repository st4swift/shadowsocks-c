#include "buffer.h"

#include <stdckdint.h>
#include <stdlib.h>
#include <string.h>

bool ss_buf_init(ss_buf_t *b, size_t initial_cap) {
    *b = (ss_buf_t){};
    if (initial_cap == 0) {
        return true;
    }
    if (initial_cap > SS_BUF_MAX_CAP) {
        return false;
    }
    b->data = malloc(initial_cap);
    if (b->data == nullptr) {
        return false;
    }
    b->cap = initial_cap;
    return true;
}

void ss_buf_free(ss_buf_t *b) {
    if (b == nullptr) {
        return;
    }
    free(b->data);
    *b = (ss_buf_t){};
}

void ss_buf_reset(ss_buf_t *b) {
    b->head = 0;
    b->tail = 0;
}

bool ss_buf_reserve(ss_buf_t *b, size_t extra) {
    if (extra <= b->cap - b->tail) {
        return true;
    }

    size_t used = b->tail - b->head;
    size_t needed = 0;
    if (ckd_add(&needed, used, extra) || needed > SS_BUF_MAX_CAP) {
        return false;
    }

    if (b->head > 0 && needed <= b->cap) {
        if (used > 0) {
            memmove(b->data, b->data + b->head, used);
        }
        b->head = 0;
        b->tail = used;
        return true;
    }

    size_t new_cap = b->cap ? b->cap : 4'096;
    while (new_cap < needed) {
        if (new_cap > SS_BUF_MAX_CAP / 2) {
            new_cap = SS_BUF_MAX_CAP;
            break;
        }
        new_cap *= 2;
    }
    if (new_cap < needed) {
        return false;
    }

    uint8_t *new_data = malloc(new_cap);
    if (new_data == nullptr) {
        return false;
    }
    if (used > 0) {
        memcpy(new_data, b->data + b->head, used);
    }
    free(b->data);
    b->data = new_data;
    b->cap = new_cap;
    b->head = 0;
    b->tail = used;
    return true;
}

bool ss_buf_append(ss_buf_t *b, const void *src, size_t len) {
    if (len == 0) {
        return true;
    }
    if (!ss_buf_reserve(b, len)) {
        return false;
    }
    memcpy(b->data + b->tail, src, len);
    b->tail += len;
    return true;
}

void ss_buf_commit(ss_buf_t *b, size_t n) {
    size_t avail = b->cap - b->tail;
    b->tail += (n < avail) ? n : avail;
}

void ss_buf_consume(ss_buf_t *b, size_t n) {
    size_t used = b->tail - b->head;
    if (n >= used) {
        b->head = 0;
        b->tail = 0;
    } else {
        b->head += n;
        if (b->head >= b->cap / 2) {
            size_t rem = b->tail - b->head;
            memmove(b->data, b->data + b->head, rem);
            b->head = 0;
            b->tail = rem;
        }
    }
}
