#include "local_udp.h"
#include "addr.h"
#include "log.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static constexpr size_t   SS_LUDP_HASH_BUCKETS = 256;
static constexpr size_t   SS_LUDP_MAX_PKT      = 65'535;
static constexpr uint64_t SS_LUDP_DNS_TTL_MS   = 60'000ULL;

typedef struct ss_local_udp_sess {
    ss_local_udp_t *udp;
    struct sockaddr_storage client_sa;
    socklen_t client_sa_len;
    char client_str[64];

    int remote_fd;
    sa_family_t remote_family;

    /* SIP022 client session state */
    uint8_t client_session_id[8];
    uint64_t client_packet_id;
    bool has_server_session;
    uint8_t server_session_id[8];
    ss_udp_window_t replay_win;

    uint64_t last_activity_ms;

    size_t bucket;
    struct ss_local_udp_sess *hash_prev;
    struct ss_local_udp_sess *hash_next;
    struct ss_local_udp_sess *lru_prev;
    struct ss_local_udp_sess *lru_next;
} ss_local_udp_sess_t;

struct ss_local_udp {
    ss_evloop_t *loop;
    ss_dns_t *dns;
    const ss_crypto_t *crypto;
    ss_replay_filter_t *replay;

    int local_fd;
    struct sockaddr_storage bound_sa;
    socklen_t bound_sa_len;
    uint16_t bound_port;

    char remote_host[256];
    uint16_t remote_port;
    bool remote_is_literal;
    bool has_remote_sa;
    struct sockaddr_storage remote_sa;
    socklen_t remote_sa_len;
    uint64_t remote_resolved_ms;
    ss_dns_req_t *dns_req;

    uint64_t timeout_ms;
    size_t max_sessions;

    ss_local_udp_sess_t *buckets[SS_LUDP_HASH_BUCKETS];
    ss_local_udp_sess_t *lru_head;
    ss_local_udp_sess_t *lru_tail;
    size_t num_sessions;

    uint8_t pkt_buf[SS_LUDP_MAX_PKT + 128];
    uint8_t plain_buf[SS_LUDP_MAX_PKT + SS_ADDR_MAX_HEADER_LEN + 1'024];
    uint8_t out_buf[SS_LUDP_MAX_PKT + SS_ADDR_MAX_HEADER_LEN + 1'024];
};

[[nodiscard]] static size_t sockaddr_hash(const struct sockaddr_storage *sa) {
    uint32_t h = 2166136261U;
    const uint8_t *bytes = nullptr;
    size_t nbytes = 0;
    uint16_t port = 0;

    if (sa->ss_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)sa;
        bytes = (const uint8_t *)&sin->sin_addr;
        nbytes = 4;
        port = sin->sin_port;
    } else if (sa->ss_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)sa;
        bytes = (const uint8_t *)&sin6->sin6_addr;
        nbytes = 16;
        port = sin6->sin6_port;
    }

    for (size_t i = 0; i < nbytes; i++) {
        h ^= bytes[i];
        h *= 16777619U;
    }
    h ^= (uint8_t)(port & 0xFFU);
    h *= 16777619U;
    h ^= (uint8_t)((port >> 8) & 0xFFU);
    h *= 16777619U;
    return (size_t)(h & (SS_LUDP_HASH_BUCKETS - 1));
}

[[nodiscard]] static bool sockaddr_equal(const struct sockaddr_storage *a,
                                         const struct sockaddr_storage *b) {
    if (a->ss_family != b->ss_family) {
        return false;
    }
    if (a->ss_family == AF_INET) {
        const struct sockaddr_in *sa = (const struct sockaddr_in *)a;
        const struct sockaddr_in *sb = (const struct sockaddr_in *)b;
        return sa->sin_port == sb->sin_port &&
               memcmp(&sa->sin_addr, &sb->sin_addr, sizeof(sa->sin_addr)) == 0;
    }
    if (a->ss_family == AF_INET6) {
        const struct sockaddr_in6 *sa = (const struct sockaddr_in6 *)a;
        const struct sockaddr_in6 *sb = (const struct sockaddr_in6 *)b;
        return sa->sin6_port == sb->sin6_port &&
               memcmp(&sa->sin6_addr, &sb->sin6_addr, sizeof(sa->sin6_addr)) == 0;
    }
    return false;
}

static void lru_unlink(ss_local_udp_t *udp, ss_local_udp_sess_t *s) {
    if (s->lru_prev != nullptr) {
        s->lru_prev->lru_next = s->lru_next;
    } else {
        udp->lru_head = s->lru_next;
    }
    if (s->lru_next != nullptr) {
        s->lru_next->lru_prev = s->lru_prev;
    } else {
        udp->lru_tail = s->lru_prev;
    }
    s->lru_prev = nullptr;
    s->lru_next = nullptr;
}

static void lru_push_front(ss_local_udp_t *udp, ss_local_udp_sess_t *s) {
    s->lru_prev = nullptr;
    s->lru_next = udp->lru_head;
    if (udp->lru_head != nullptr) {
        udp->lru_head->lru_prev = s;
    } else {
        udp->lru_tail = s;
    }
    udp->lru_head = s;
}

static void sess_touch(ss_local_udp_t *udp, ss_local_udp_sess_t *s, uint64_t now_ms) {
    s->last_activity_ms = now_ms;
    if (udp->lru_head != s) {
        lru_unlink(udp, s);
        lru_push_front(udp, s);
    }
}

static void sess_destroy(ss_local_udp_t *udp, ss_local_udp_sess_t *s) {
    if (s == nullptr) {
        return;
    }
    if (s->remote_fd >= 0) {
        ss_evloop_del(udp->loop, s->remote_fd);
        close(s->remote_fd);
        s->remote_fd = -1;
    }

    if (s->hash_prev != nullptr) {
        s->hash_prev->hash_next = s->hash_next;
    } else {
        udp->buckets[s->bucket] = s->hash_next;
    }
    if (s->hash_next != nullptr) {
        s->hash_next->hash_prev = s->hash_prev;
    }

    lru_unlink(udp, s);
    udp->num_sessions--;
    free(s);
}

[[nodiscard]] static ss_local_udp_sess_t *sess_find(ss_local_udp_t *udp,
                                                    const struct sockaddr_storage *client_sa) {
    size_t b = sockaddr_hash(client_sa);
    for (ss_local_udp_sess_t *s = udp->buckets[b]; s != nullptr; s = s->hash_next) {
        if (sockaddr_equal(&s->client_sa, client_sa)) {
            return s;
        }
    }
    return nullptr;
}

static void on_remote_dns(int status,
                          const struct sockaddr_storage *addrs,
                          const socklen_t *addr_lens,
                          size_t naddrs,
                          void *udata) {
    ss_local_udp_t *udp = udata;
    udp->dns_req = nullptr;
    if (status != 0 || naddrs == 0) {
        LOG_W("Local UDP: failed to resolve remote server '%s': %s",
              udp->remote_host, gai_strerror(status));
        return;
    }
    udp->remote_sa = addrs[0];
    udp->remote_sa_len = addr_lens[0];
    udp->has_remote_sa = true;
    udp->remote_resolved_ms = ss_now_ms();
}

static void maybe_refresh_remote_dns(ss_local_udp_t *udp, uint64_t now_ms) {
    if (udp->remote_is_literal || udp->dns_req != nullptr || udp->dns == nullptr) {
        return;
    }
    if (!udp->has_remote_sa || (now_ms - udp->remote_resolved_ms >= SS_LUDP_DNS_TTL_MS)) {
        udp->dns_req = ss_dns_resolve(udp->dns, udp->remote_host, udp->remote_port,
                                      SOCK_DGRAM, on_remote_dns, udp);
    }
}

static void on_remote_readable([[maybe_unused]] ss_evloop_t *loop,
                               int fd,
                               uint32_t events,
                               void *udata) {
    ss_local_udp_sess_t *sess = udata;
    ss_local_udp_t *udp = sess->udp;

    if ((events & (SS_EV_READ | SS_EV_ERR)) == 0) {
        return;
    }

    uint64_t now = ss_now_ms();
    for (;;) {
        struct sockaddr_storage from_sa = {};
        socklen_t from_len = sizeof(from_sa);
        ssize_t n = recvfrom(fd, udp->pkt_buf, sizeof(udp->pkt_buf), 0,
                             (struct sockaddr *)&from_sa, &from_len);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            LOG_D("Local UDP recvfrom(remote) error: %s", strerror(errno));
            break;
        }
        if (n == 0) {
            continue;
        }

        size_t reply_len = 0;
        if (udp->crypto->info->is_aead2022) {
            ss_udp2022_resp_meta_t meta = {};
            size_t payload_len = 0;
            ss_crypto_err_t rc = ss_aead2022_udp_decrypt_server(
                udp->crypto, sess->client_session_id,
                udp->pkt_buf, (size_t)n,
                &meta, udp->plain_buf, sizeof(udp->plain_buf), &payload_len);
            if (rc != SS_CRYPTO_OK) {
                LOG_D("Local UDP SIP022 decrypt failed: %s", ss_crypto_err_str(rc));
                continue;
            }

            if (!sess->has_server_session ||
                memcmp(sess->server_session_id, meta.server_session_id, 8) != 0) {
                memcpy(sess->server_session_id, meta.server_session_id, 8);
                ss_udp_window_init(&sess->replay_win);
                sess->has_server_session = true;
            }
            if (ss_udp_window_is_replay(&sess->replay_win, meta.packet_id)) {
                LOG_D("Local UDP SIP022 replay dropped (pkt_id=%llu)",
                      (unsigned long long)meta.packet_id);
                continue;
            }

            udp->out_buf[0] = 0x00;
            udp->out_buf[1] = 0x00;
            udp->out_buf[2] = 0x00;
            size_t addr_len = 0;
            if (!ss_addr_serialize(&meta.src_addr, udp->out_buf + 3,
                                   sizeof(udp->out_buf) - 3, &addr_len) ||
                3 + addr_len + payload_len > sizeof(udp->out_buf)) {
                continue;
            }
            if (payload_len > 0) {
                memcpy(udp->out_buf + 3 + addr_len, udp->plain_buf, payload_len);
            }
            reply_len = 3 + addr_len + payload_len;
        } else {
            size_t plain_len = 0;
            ss_crypto_err_t rc = ss_aead_udp_decrypt(
                udp->crypto, udp->replay,
                udp->pkt_buf, (size_t)n,
                udp->out_buf + 3, sizeof(udp->out_buf) - 3, &plain_len);
            if (rc != SS_CRYPTO_OK) {
                LOG_D("Local UDP AEAD-2017 decrypt failed: %s", ss_crypto_err_str(rc));
                continue;
            }
            ss_addr_t src_addr = {};
            size_t consumed = 0;
            if (ss_addr_parse(udp->out_buf + 3, plain_len, &src_addr, &consumed) != SS_ADDR_OK) {
                continue;
            }
            udp->out_buf[0] = 0x00;
            udp->out_buf[1] = 0x00;
            udp->out_buf[2] = 0x00;
            reply_len = 3 + plain_len;
        }

        sess_touch(udp, sess, now);
        ssize_t sent = sendto(udp->local_fd, udp->out_buf, reply_len, 0,
                              (const struct sockaddr *)&sess->client_sa, sess->client_sa_len);
        if (sent < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
            LOG_D("Local UDP sendto(%s) failed: %s", sess->client_str, strerror(errno));
        }
    }
}

[[nodiscard]] static bool sess_ensure_remote_fd(ss_local_udp_t *udp, ss_local_udp_sess_t *s) {
    sa_family_t want = udp->remote_sa.ss_family;
    if (s->remote_fd >= 0 && s->remote_family == want) {
        return true;
    }
    if (s->remote_fd >= 0) {
        ss_evloop_del(udp->loop, s->remote_fd);
        close(s->remote_fd);
        s->remote_fd = -1;
    }

    int fd = socket(want, SOCK_DGRAM, 0);
    if (fd < 0) {
        return false;
    }
    if (!ss_set_nonblock_cloexec(fd) ||
        !ss_evloop_add(udp->loop, fd, SS_EV_READ, on_remote_readable, s)) {
        close(fd);
        return false;
    }
    s->remote_fd = fd;
    s->remote_family = want;
    return true;
}

[[nodiscard]] static ss_local_udp_sess_t *sess_get_or_create(ss_local_udp_t *udp,
                                                             const struct sockaddr_storage *client_sa,
                                                             socklen_t client_sa_len,
                                                             uint64_t now_ms) {
    ss_local_udp_sess_t *s = sess_find(udp, client_sa);
    if (s != nullptr) {
        sess_touch(udp, s, now_ms);
        return s;
    }

    if (udp->num_sessions >= udp->max_sessions && udp->lru_tail != nullptr) {
        sess_destroy(udp, udp->lru_tail);
    }

    s = calloc(1, sizeof(ss_local_udp_sess_t));
    if (s == nullptr) {
        return nullptr;
    }
    s->udp = udp;
    s->client_sa = *client_sa;
    s->client_sa_len = client_sa_len;
    s->remote_fd = -1;
    s->last_activity_ms = now_ms;
    ss_sockaddr_format((const struct sockaddr *)client_sa, s->client_str, sizeof(s->client_str));

    if (udp->crypto->info->is_aead2022) {
        if (RAND_bytes(s->client_session_id, 8) != 1) {
            free(s);
            return nullptr;
        }
        s->client_packet_id = 0;
        ss_udp_window_init(&s->replay_win);
    }

    size_t b = sockaddr_hash(client_sa);
    s->bucket = b;
    s->hash_next = udp->buckets[b];
    if (udp->buckets[b] != nullptr) {
        udp->buckets[b]->hash_prev = s;
    }
    udp->buckets[b] = s;

    lru_push_front(udp, s);
    udp->num_sessions++;
    return s;
}

static void on_local_readable([[maybe_unused]] ss_evloop_t *loop,
                              int fd,
                              uint32_t events,
                              void *udata) {
    ss_local_udp_t *udp = udata;
    if ((events & (SS_EV_READ | SS_EV_ERR)) == 0) {
        return;
    }

    uint64_t now = ss_now_ms();
    maybe_refresh_remote_dns(udp, now);

    for (;;) {
        struct sockaddr_storage client_sa = {};
        socklen_t client_len = sizeof(client_sa);
        ssize_t n = recvfrom(fd, udp->pkt_buf, sizeof(udp->pkt_buf), 0,
                             (struct sockaddr *)&client_sa, &client_len);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            LOG_D("Local UDP recvfrom error: %s", strerror(errno));
            break;
        }

        /* RFC 1928 UDP request: [RSV(2)=0][FRAG(1)=0][ATYP][DST.ADDR][DST.PORT][DATA] */
        if (n < 10 || udp->pkt_buf[0] != 0x00 || udp->pkt_buf[1] != 0x00 || udp->pkt_buf[2] != 0x00) {
            continue;
        }
        if (!udp->has_remote_sa) {
            maybe_refresh_remote_dns(udp, now);
            continue;
        }

        ss_addr_t target = {};
        size_t consumed = 0;
        if (ss_addr_parse(udp->pkt_buf + 3, (size_t)n - 3, &target, &consumed) != SS_ADDR_OK) {
            continue;
        }

        const uint8_t *payload = udp->pkt_buf + 3 + consumed;
        size_t payload_len = (size_t)n - 3 - consumed;

        ss_local_udp_sess_t *sess = sess_get_or_create(udp, &client_sa, client_len, now);
        if (sess == nullptr || !sess_ensure_remote_fd(udp, sess)) {
            continue;
        }

        size_t out_len = 0;
        ss_crypto_err_t rc = SS_CRYPTO_ERR;
        if (udp->crypto->info->is_aead2022) {
            rc = ss_aead2022_udp_encrypt_client(udp->crypto,
                                                sess->client_session_id,
                                                sess->client_packet_id++,
                                                &target, payload, payload_len,
                                                udp->out_buf, sizeof(udp->out_buf), &out_len);
        } else {
            rc = ss_aead_udp_encrypt(udp->crypto,
                                     udp->pkt_buf + 3, (size_t)n - 3,
                                     udp->out_buf, sizeof(udp->out_buf), &out_len);
        }

        if (rc != SS_CRYPTO_OK) {
            continue;
        }

        ssize_t sent = sendto(sess->remote_fd, udp->out_buf, out_len, 0,
                              (const struct sockaddr *)&udp->remote_sa, udp->remote_sa_len);
        if (sent < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
            LOG_D("Local UDP sendto(remote) failed: %s", strerror(errno));
        }
    }
}

[[nodiscard]] static bool parse_literal_ip(const char *host, uint16_t port,
                                           struct sockaddr_storage *out_sa,
                                           socklen_t *out_len) {
    char clean[256] = {};
    size_t len = strlen(host);
    if (len >= 2 && host[0] == '[' && host[len - 1] == ']') {
        if (len - 2 >= sizeof(clean)) return false;
        memcpy(clean, host + 1, len - 2);
        clean[len - 2] = '\0';
    } else {
        if (len >= sizeof(clean)) return false;
        memcpy(clean, host, len + 1);
    }

    struct in_addr v4 = {};
    if (inet_pton(AF_INET, clean, &v4) == 1) {
        struct sockaddr_in *sin = (struct sockaddr_in *)out_sa;
        *sin = (struct sockaddr_in){
            .sin_family = AF_INET,
            .sin_port = htons(port),
            .sin_addr = v4,
        };
        *out_len = sizeof(*sin);
        return true;
    }

    struct in6_addr v6 = {};
    if (inet_pton(AF_INET6, clean, &v6) == 1) {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)out_sa;
        *sin6 = (struct sockaddr_in6){
            .sin6_family = AF_INET6,
            .sin6_port = htons(port),
            .sin6_addr = v6,
        };
        *out_len = sizeof(*sin6);
        return true;
    }

    return false;
}

[[nodiscard]] static int bind_local_udp(const char *bind_addr, uint16_t port,
                                        struct sockaddr_storage *bound_sa,
                                        socklen_t *bound_len,
                                        uint16_t *bound_port) {
    const char *addr_try = (bind_addr != nullptr && bind_addr[0] != '\0') ? bind_addr : "127.0.0.1";
    char port_str[16] = {};
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);

    struct addrinfo hints = {
        .ai_family = AF_UNSPEC,
        .ai_socktype = SOCK_DGRAM,
        .ai_flags = AI_PASSIVE,
    };
    struct addrinfo *res = nullptr;
    int gai = getaddrinfo(addr_try, port_str, &hints, &res);
    if (gai != 0) {
        LOG_E("Local UDP getaddrinfo(%s:%u): %s", addr_try, (unsigned)port, gai_strerror(gai));
        return -1;
    }

    int fd = -1;
    for (struct addrinfo *ai = res; ai != nullptr; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;

        int on = 1;
        (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
        if (ai->ai_family == AF_INET6 && strcmp(addr_try, "::") == 0) {
            int off = 0;
            (void)setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off));
        }

        if (bind(fd, ai->ai_addr, ai->ai_addrlen) == 0) {
            *bound_len = sizeof(*bound_sa);
            if (getsockname(fd, (struct sockaddr *)bound_sa, bound_len) == 0) {
                if (bound_sa->ss_family == AF_INET) {
                    *bound_port = ntohs(((struct sockaddr_in *)bound_sa)->sin_port);
                } else if (bound_sa->ss_family == AF_INET6) {
                    *bound_port = ntohs(((struct sockaddr_in6 *)bound_sa)->sin6_port);
                }
            }
            break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

ss_local_udp_t *ss_local_udp_create(ss_evloop_t *loop,
                                    ss_dns_t *dns,
                                    const ss_crypto_t *crypto,
                                    ss_replay_filter_t *replay,
                                    const char *local_addr,
                                    uint16_t local_port,
                                    const char *remote_host,
                                    uint16_t remote_port,
                                    int timeout_sec,
                                    size_t max_sessions) {
    if (loop == nullptr || crypto == nullptr || remote_host == nullptr || remote_host[0] == '\0') {
        return nullptr;
    }

    ss_local_udp_t *udp = calloc(1, sizeof(ss_local_udp_t));
    if (udp == nullptr) {
        return nullptr;
    }

    udp->loop = loop;
    udp->dns = dns;
    udp->crypto = crypto;
    udp->replay = replay;
    udp->local_fd = -1;
    snprintf(udp->remote_host, sizeof(udp->remote_host), "%s", remote_host);
    udp->remote_port = remote_port;
    udp->timeout_ms = (uint64_t)(timeout_sec > 0 ? timeout_sec : 60) * 1'000ULL;
    udp->max_sessions = (max_sessions > 0) ? max_sessions : 512;

    if (parse_literal_ip(remote_host, remote_port, &udp->remote_sa, &udp->remote_sa_len)) {
        udp->remote_is_literal = true;
        udp->has_remote_sa = true;
    }

    udp->local_fd = bind_local_udp(local_addr, local_port,
                                   &udp->bound_sa, &udp->bound_sa_len, &udp->bound_port);
    if (udp->local_fd < 0 || !ss_set_nonblock_cloexec(udp->local_fd) ||
        !ss_evloop_add(loop, udp->local_fd, SS_EV_READ, on_local_readable, udp)) {
        LOG_E("Failed to bind local UDP relay on %s:%u", local_addr ? local_addr : "127.0.0.1",
              (unsigned)local_port);
        if (udp->local_fd >= 0) close(udp->local_fd);
        free(udp);
        return nullptr;
    }

    if (!udp->remote_is_literal && udp->dns != nullptr) {
        udp->dns_req = ss_dns_resolve(udp->dns, udp->remote_host, udp->remote_port,
                                      SOCK_DGRAM, on_remote_dns, udp);
    }

    return udp;
}

void ss_local_udp_destroy(ss_local_udp_t *udp) {
    if (udp == nullptr) {
        return;
    }
    if (udp->dns_req != nullptr) {
        ss_dns_cancel(udp->dns_req);
        udp->dns_req = nullptr;
    }
    while (udp->lru_head != nullptr) {
        sess_destroy(udp, udp->lru_head);
    }
    if (udp->local_fd >= 0) {
        ss_evloop_del(udp->loop, udp->local_fd);
        close(udp->local_fd);
        udp->local_fd = -1;
    }
    free(udp);
}

void ss_local_udp_tick(ss_local_udp_t *udp, uint64_t now_ms) {
    if (udp == nullptr) {
        return;
    }
    while (udp->lru_tail != nullptr) {
        ss_local_udp_sess_t *s = udp->lru_tail;
        if (now_ms >= s->last_activity_ms && (now_ms - s->last_activity_ms) >= udp->timeout_ms) {
            sess_destroy(udp, s);
        } else {
            break;
        }
    }
    maybe_refresh_remote_dns(udp, now_ms);
}

uint16_t ss_local_udp_port(const ss_local_udp_t *udp) {
    return (udp != nullptr) ? udp->bound_port : 0;
}

bool ss_local_udp_bound_addr(const ss_local_udp_t *udp,
                             struct sockaddr_storage *out_sa,
                             socklen_t *out_len) {
    if (udp == nullptr || out_sa == nullptr || out_len == nullptr) {
        return false;
    }
    *out_sa = udp->bound_sa;
    *out_len = udp->bound_sa_len;
    return true;
}
