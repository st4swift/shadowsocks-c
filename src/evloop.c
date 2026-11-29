#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif

#include "evloop.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
#define SS_USE_KQUEUE 1
#include <sys/event.h>
#include <sys/time.h>
#include <sys/types.h>
#elif defined(__linux__)
#define SS_USE_EPOLL 1
#include <sys/epoll.h>
#else
#define SS_USE_POLL 1
#include <poll.h>
#endif

static constexpr size_t SS_EVLOOP_MAX_EVENTS = 256;

typedef struct {
    bool active;
    uint32_t events;
    uint32_t gen;
    ss_ev_cb_t cb;
    void *udata;
} ss_ev_entry_t;

struct ss_evloop {
#if defined(SS_USE_KQUEUE)
    int kq;
#elif defined(SS_USE_EPOLL)
    int epfd;
#endif
    ss_ev_entry_t *entries;
    size_t cap;
    bool running;
};

uint64_t ss_now_ms(void) {
    struct timespec ts = {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1'000ULL + (uint64_t)(ts.tv_nsec / 1'000'000L);
}

bool ss_set_nonblock_cloexec(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        return false;
    }
    int fdflags = fcntl(fd, F_GETFD, 0);
    if (fdflags >= 0) {
        (void)fcntl(fd, F_SETFD, fdflags | FD_CLOEXEC);
    }
    return true;
}

const char *ss_evloop_backend_name(void) {
#if defined(SS_USE_KQUEUE)
    return "kqueue";
#elif defined(SS_USE_EPOLL)
    return "epoll";
#else
    return "poll";
#endif
}

[[nodiscard]] static bool ensure_cap(ss_evloop_t *loop, int fd) {
    if (fd < 0) {
        return false;
    }
    if ((size_t)fd < loop->cap) {
        return true;
    }
    size_t new_cap = loop->cap ? loop->cap : 64;
    while (new_cap <= (size_t)fd) {
        new_cap *= 2;
    }
    ss_ev_entry_t *new_entries = realloc(loop->entries, new_cap * sizeof(ss_ev_entry_t));
    if (new_entries == nullptr) {
        return false;
    }
    memset(new_entries + loop->cap, 0, (new_cap - loop->cap) * sizeof(ss_ev_entry_t));
    loop->entries = new_entries;
    loop->cap = new_cap;
    return true;
}

ss_evloop_t *ss_evloop_create(void) {
    ss_evloop_t *loop = calloc(1, sizeof(*loop));
    if (loop == nullptr) {
        return nullptr;
    }
#if defined(SS_USE_KQUEUE)
    loop->kq = kqueue();
    if (loop->kq < 0) {
        free(loop);
        return nullptr;
    }
    int fdflags = fcntl(loop->kq, F_GETFD, 0);
    if (fdflags >= 0) {
        (void)fcntl(loop->kq, F_SETFD, fdflags | FD_CLOEXEC);
    }
#elif defined(SS_USE_EPOLL)
    loop->epfd = epoll_create1(EPOLL_CLOEXEC);
    if (loop->epfd < 0) {
        free(loop);
        return nullptr;
    }
#endif
    loop->running = true;
    return loop;
}

void ss_evloop_destroy(ss_evloop_t *loop) {
    if (loop == nullptr) {
        return;
    }
#if defined(SS_USE_KQUEUE)
    if (loop->kq >= 0) {
        close(loop->kq);
    }
#elif defined(SS_USE_EPOLL)
    if (loop->epfd >= 0) {
        close(loop->epfd);
    }
#endif
    free(loop->entries);
    free(loop);
}

void ss_evloop_stop(ss_evloop_t *loop) {
    if (loop != nullptr) {
        loop->running = false;
    }
}

bool ss_evloop_is_running(const ss_evloop_t *loop) {
    return loop != nullptr && loop->running;
}

bool ss_evloop_add(ss_evloop_t *loop, int fd, uint32_t events, ss_ev_cb_t cb, void *udata) {
    if (loop == nullptr || fd < 0 || cb == nullptr || !ensure_cap(loop, fd)) {
        return false;
    }
    ss_ev_entry_t *e = &loop->entries[fd];
    e->gen++;
    if (e->gen == 0) {
        e->gen = 1;
    }

#if defined(SS_USE_KQUEUE)
    struct kevent ch[2] = {};
    int nch = 0;
    if ((events & SS_EV_READ) != 0) {
        EV_SET(&ch[nch++], (uintptr_t)fd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0,
               (void *)(uintptr_t)e->gen);
    }
    if ((events & SS_EV_WRITE) != 0) {
        EV_SET(&ch[nch++], (uintptr_t)fd, EVFILT_WRITE, EV_ADD | EV_ENABLE, 0, 0,
               (void *)(uintptr_t)e->gen);
    }
    if (nch > 0 && kevent(loop->kq, ch, nch, nullptr, 0, nullptr) < 0) {
        return false;
    }
#elif defined(SS_USE_EPOLL)
    struct epoll_event ev = {};
    if ((events & SS_EV_READ) != 0)  ev.events |= EPOLLIN;
    if ((events & SS_EV_WRITE) != 0) ev.events |= EPOLLOUT;
    ev.data.u64 = ((uint64_t)e->gen << 32) | (uint32_t)fd;
    if (epoll_ctl(loop->epfd, EPOLL_CTL_ADD, fd, &ev) < 0) {
        return false;
    }
#endif

    e->active = true;
    e->events = events;
    e->cb = cb;
    e->udata = udata;
    return true;
}

bool ss_evloop_mod(ss_evloop_t *loop, int fd, uint32_t events) {
    if (loop == nullptr || fd < 0 || (size_t)fd >= loop->cap || !loop->entries[fd].active) {
        return false;
    }
    ss_ev_entry_t *e = &loop->entries[fd];
    if (e->events == events) {
        return true;
    }

#if defined(SS_USE_KQUEUE)
    struct kevent ch[2] = {};
    int nch = 0;
    if ((events & SS_EV_READ) != 0 && (e->events & SS_EV_READ) == 0) {
        EV_SET(&ch[nch++], (uintptr_t)fd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0,
               (void *)(uintptr_t)e->gen);
    } else if ((events & SS_EV_READ) == 0 && (e->events & SS_EV_READ) != 0) {
        EV_SET(&ch[nch++], (uintptr_t)fd, EVFILT_READ, EV_DELETE, 0, 0, nullptr);
    }

    if ((events & SS_EV_WRITE) != 0 && (e->events & SS_EV_WRITE) == 0) {
        EV_SET(&ch[nch++], (uintptr_t)fd, EVFILT_WRITE, EV_ADD | EV_ENABLE, 0, 0,
               (void *)(uintptr_t)e->gen);
    } else if ((events & SS_EV_WRITE) == 0 && (e->events & SS_EV_WRITE) != 0) {
        EV_SET(&ch[nch++], (uintptr_t)fd, EVFILT_WRITE, EV_DELETE, 0, 0, nullptr);
    }

    if (nch > 0 && kevent(loop->kq, ch, nch, nullptr, 0, nullptr) < 0) {
        return false;
    }
#elif defined(SS_USE_EPOLL)
    struct epoll_event ev = {};
    if ((events & SS_EV_READ) != 0)  ev.events |= EPOLLIN;
    if ((events & SS_EV_WRITE) != 0) ev.events |= EPOLLOUT;
    ev.data.u64 = ((uint64_t)e->gen << 32) | (uint32_t)fd;
    if (epoll_ctl(loop->epfd, EPOLL_CTL_MOD, fd, &ev) < 0) {
        return false;
    }
#endif

    e->events = events;
    return true;
}

void ss_evloop_del(ss_evloop_t *loop, int fd) {
    if (loop == nullptr || fd < 0 || (size_t)fd >= loop->cap || !loop->entries[fd].active) {
        return;
    }
    ss_ev_entry_t *e = &loop->entries[fd];

#if defined(SS_USE_KQUEUE)
    struct kevent ch[2] = {};
    int nch = 0;
    if ((e->events & SS_EV_READ) != 0) {
        EV_SET(&ch[nch++], (uintptr_t)fd, EVFILT_READ, EV_DELETE, 0, 0, nullptr);
    }
    if ((e->events & SS_EV_WRITE) != 0) {
        EV_SET(&ch[nch++], (uintptr_t)fd, EVFILT_WRITE, EV_DELETE, 0, 0, nullptr);
    }
    if (nch > 0) {
        (void)kevent(loop->kq, ch, nch, nullptr, 0, nullptr);
    }
#elif defined(SS_USE_EPOLL)
    (void)epoll_ctl(loop->epfd, EPOLL_CTL_DEL, fd, nullptr);
#endif

    e->active = false;
    e->events = SS_EV_NONE;
    e->cb = nullptr;
    e->udata = nullptr;
    e->gen++;
    if (e->gen == 0) {
        e->gen = 1;
    }
}

int ss_evloop_poll(ss_evloop_t *loop, int timeout_ms) {
    if (loop == nullptr) {
        return -1;
    }

#if defined(SS_USE_KQUEUE)
    struct kevent evs[SS_EVLOOP_MAX_EVENTS] = {};
    struct timespec ts = {};
    struct timespec *tsp = nullptr;
    if (timeout_ms >= 0) {
        ts.tv_sec = timeout_ms / 1'000;
        ts.tv_nsec = (timeout_ms % 1'000) * 1'000'000L;
        tsp = &ts;
    }

    int n = kevent(loop->kq, nullptr, 0, evs, (int)SS_EVLOOP_MAX_EVENTS, tsp);
    if (n < 0) {
        return (errno == EINTR) ? 0 : -1;
    }

    for (int i = 0; i < n; i++) {
        int fd = (int)evs[i].ident;
        uint32_t ev_gen = (uint32_t)(uintptr_t)evs[i].udata;
        if (fd < 0 || (size_t)fd >= loop->cap) {
            continue;
        }
        ss_ev_entry_t *e = &loop->entries[fd];
        if (!e->active || e->gen != ev_gen || e->cb == nullptr) {
            continue;
        }

        uint32_t mask = SS_EV_NONE;
        if (evs[i].filter == EVFILT_READ) {
            mask |= SS_EV_READ;
        } else if (evs[i].filter == EVFILT_WRITE) {
            mask |= SS_EV_WRITE;
        }
        if ((evs[i].flags & EV_ERROR) != 0) {
            mask |= SS_EV_ERR;
        }
        if ((mask & e->events) == 0 && (mask & SS_EV_ERR) == 0) {
            continue;
        }
        e->cb(loop, fd, mask, e->udata);
    }
    return n;

#elif defined(SS_USE_EPOLL)
    struct epoll_event evs[SS_EVLOOP_MAX_EVENTS] = {};
    int n = epoll_wait(loop->epfd, evs, (int)SS_EVLOOP_MAX_EVENTS, timeout_ms);
    if (n < 0) {
        return (errno == EINTR) ? 0 : -1;
    }

    for (int i = 0; i < n; i++) {
        int fd = (int)(evs[i].data.u64 & 0xFFFFFFFFU);
        uint32_t ev_gen = (uint32_t)(evs[i].data.u64 >> 32);
        if (fd < 0 || (size_t)fd >= loop->cap) {
            continue;
        }
        ss_ev_entry_t *e = &loop->entries[fd];
        if (!e->active || e->gen != ev_gen || e->cb == nullptr) {
            continue;
        }

        uint32_t mask = SS_EV_NONE;
        if ((evs[i].events & (EPOLLIN | EPOLLHUP)) != 0) mask |= SS_EV_READ;
        if ((evs[i].events & EPOLLOUT) != 0)             mask |= SS_EV_WRITE;
        if ((evs[i].events & EPOLLERR) != 0)             mask |= SS_EV_ERR;
        if ((mask & e->events) == 0 && (mask & SS_EV_ERR) == 0) {
            continue;
        }
        e->cb(loop, fd, mask, e->udata);
    }
    return n;

#else
    size_t count = 0;
    for (size_t i = 0; i < loop->cap; i++) {
        if (loop->entries[i].active && loop->entries[i].events != 0) {
            count++;
        }
    }
    if (count == 0) {
        if (timeout_ms > 0) {
            struct timespec ts = {
                .tv_sec = timeout_ms / 1'000,
                .tv_nsec = (timeout_ms % 1'000) * 1'000'000L,
            };
            nanosleep(&ts, nullptr);
        }
        return 0;
    }

    struct pollfd *pfds = malloc(count * sizeof(struct pollfd));
    uint32_t *gens = malloc(count * sizeof(uint32_t));
    if (pfds == nullptr || gens == nullptr) {
        free(pfds);
        free(gens);
        return -1;
    }

    size_t idx = 0;
    for (size_t i = 0; i < loop->cap; i++) {
        if (loop->entries[i].active && loop->entries[i].events != 0) {
            pfds[idx] = (struct pollfd){
                .fd = (int)i,
                .events = (short)(((loop->entries[i].events & SS_EV_READ) ? POLLIN : 0) |
                                  ((loop->entries[i].events & SS_EV_WRITE) ? POLLOUT : 0)),
            };
            gens[idx++] = loop->entries[i].gen;
        }
    }

    int n = poll(pfds, (nfds_t)count, timeout_ms);
    if (n < 0) {
        int saved = errno;
        free(pfds);
        free(gens);
        return (saved == EINTR) ? 0 : -1;
    }

    for (size_t i = 0; i < count && n > 0; i++) {
        if (pfds[i].revents == 0) {
            continue;
        }
        n--;
        int fd = pfds[i].fd;
        if (fd < 0 || (size_t)fd >= loop->cap) {
            continue;
        }
        ss_ev_entry_t *e = &loop->entries[fd];
        if (!e->active || e->gen != gens[i] || e->cb == nullptr) {
            continue;
        }
        uint32_t mask = SS_EV_NONE;
        if ((pfds[i].revents & (POLLIN | POLLHUP)) != 0)  mask |= SS_EV_READ;
        if ((pfds[i].revents & POLLOUT) != 0)             mask |= SS_EV_WRITE;
        if ((pfds[i].revents & (POLLERR | POLLNVAL)) != 0) mask |= SS_EV_ERR;
        e->cb(loop, fd, mask, e->udata);
    }

    free(pfds);
    free(gens);
    return 1;
#endif
}
