#ifndef SS_REPLAY_H
#define SS_REPLAY_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t *cur;
    uint8_t *prev;
    size_t bit_mask;
    size_t byte_len;
    size_t cur_entries;
    size_t max_entries;
    uint8_t key1[16];
    uint8_t key2[16];
} ss_replay_filter_t;

[[nodiscard]] bool ss_replay_init(ss_replay_filter_t *f);
[[nodiscard]] bool ss_replay_init_custom(ss_replay_filter_t *f,
                                         unsigned bits_pow2, size_t max_entries);
void ss_replay_free(ss_replay_filter_t *f);

[[nodiscard]] bool ss_replay_check(const ss_replay_filter_t *f, const uint8_t *salt, size_t len);
void ss_replay_add(ss_replay_filter_t *f, const uint8_t *salt, size_t len);
[[nodiscard]] bool ss_replay_check_and_add(ss_replay_filter_t *f, const uint8_t *salt, size_t len);

/* SIP022 per-session 2048-packet sliding window replay filter */
static constexpr size_t SS_UDP_WINDOW_WORDS = 32;
static constexpr size_t SS_UDP_WINDOW_BITS  = SS_UDP_WINDOW_WORDS * 64;

typedef struct {
    uint64_t bitmap[SS_UDP_WINDOW_WORDS];
    uint64_t max_id;
    bool initialized;
} ss_udp_window_t;

void ss_udp_window_init(ss_udp_window_t *w);

/* Returns true if replay/too-old (reject), false if fresh (accepted & recorded). */
[[nodiscard]] bool ss_udp_window_is_replay(ss_udp_window_t *w, uint64_t packet_id);

#endif /* SS_REPLAY_H */
