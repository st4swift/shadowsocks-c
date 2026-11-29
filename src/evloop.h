#ifndef SS_EVLOOP_H
#define SS_EVLOOP_H

#include <stdint.h>

typedef enum : uint32_t {
    SS_EV_NONE  = 0U,
    SS_EV_READ  = 1U << 0,
    SS_EV_WRITE = 1U << 1,
    SS_EV_ERR   = 1U << 2,
} ss_ev_flags_t;

typedef struct ss_evloop ss_evloop_t;

typedef void (*ss_ev_cb_t)(ss_evloop_t *loop, int fd, uint32_t events, void *udata);

[[nodiscard]] ss_evloop_t *ss_evloop_create(void);
void ss_evloop_destroy(ss_evloop_t *loop);

[[nodiscard]] bool ss_evloop_add(ss_evloop_t *loop, int fd, uint32_t events,
                                 ss_ev_cb_t cb, void *udata);
[[nodiscard]] bool ss_evloop_mod(ss_evloop_t *loop, int fd, uint32_t events);
void ss_evloop_del(ss_evloop_t *loop, int fd);

[[nodiscard]] int ss_evloop_poll(ss_evloop_t *loop, int timeout_ms);

void ss_evloop_stop(ss_evloop_t *loop);
[[nodiscard]] bool ss_evloop_is_running(const ss_evloop_t *loop);
[[nodiscard]] const char *ss_evloop_backend_name(void);

[[nodiscard]] uint64_t ss_now_ms(void);
[[nodiscard]] bool ss_set_nonblock_cloexec(int fd);

#endif /* SS_EVLOOP_H */
