#include "udp_relay.h"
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

static constexpr size_t   SS_UDP_HASH_BUCKETS        = 256;
static constexpr size_t   SS_UDP_MAX_PKT             = 65'535;
static constexpr uint64_t SS_UDP_DEFAULT_TIMEOUT_SEC = 60;
static constexpr uint64_t SS_UDP_2022_MIN_TIMEOUT_MS = 60'000ULL;

typedef struct ss_udp_session ss_udp_session_t;

typedef struct ss_udp_dns_ctx {
    ss_udp_session_t *sess;
    ss_dns_req_t *req;
    uint8_t *payload;
    size_t payload_len;
    struct ss_udp_dns_ctx *prev;
    struct ss_udp_dns_ctx *next;
} ss_udp_dns_ctx_t;

struct ss_udp_session {
    ss_udp_server_t *srv;
    struct sockaddr_storage client_sa;
    socklen_t client_sa_len;
    char client_str[64];

    /* SIP022 session state */
    bool is_2022;
    uint8_t client_session_id[8];
    uint8_t server_session_id[8];
    uint64_t server_packet_id;
    ss_udp_window_t replay_win;

    int remote_fd4;
    int remote_fd6;
    uint64_t last_activity_ms;

    ss_udp_dns_ctx_t *dns_head;

    size_t bucket;
    ss_udp_session_t *hash_prev;
    ss_udp_session_t *hash_next;

    ss_udp_session_t *lru_prev;
    ss_udp_session_t *lru_next;
};

struct ss_udp_server {
    ss_evloop_t *loop;
    ss_dns_t *dns;
    const ss_crypto_t *crypto;
    ss_replay_filter_t *replay;

    int listen_fd;
    uint16_t bound_port;
    uint64_t timeout_ms;
    size_t max_sessions;

    ss_udp_session_t *buckets[SS_UDP_HASH_BUCKETS];
    ss_udp_session_t *lru_head;
    ss_udp_session_t *lru_tail;
    size_t num_sessions;

    uint8_t pkt_buf[SS_UDP_MAX_PKT + 128];
    uint8_t plain_buf[SS_UDP_MAX_PKT + SS_ADDR_MAX_HEADER_LEN + 1'024];
    uint8_t out_buf[SS_UDP_MAX_PKT + SS_ADDR_MAX_HEADER_LEN + 1'024];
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
    return (size_t)(h & (SS_UDP_HASH_BUCKETS - 1));
}

[[nodiscard]] static size_t session_id_hash(const uint8_t sid[static 8]) {
    uint32_t h = 2166136261U;
    for (size_t i = 0; i < 8; i++) {
        h ^= sid[i];
        h *= 16777619U;
    }
    return (size_t)(h & (SS_UDP_HASH_BUCKETS - 1));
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
               memcmp(&sa->sin_addr, &sb->sin_addr, 4) == 0;
    }
    if (a->ss_family == AF_INET6) {
        const struct sockaddr_in6 *sa = (const struct sockaddr_in6 *)a;
        const struct sockaddr_in6 *sb = (const struct sockaddr_in6 *)b;
        return sa->sin6_port == sb->sin6_port &&
               memcmp(&sa->sin6_addr, &sb->sin6_addr, 16) == 0;
    }
    return false;
}

static void udp_session_lru_unlink(ss_udp_server_t *srv, ss_udp_session_t *s) {
    if (s->lru_prev != nullptr) {
        s->lru_prev->lru_next = s->lru_next;
    } else {
        srv->lru_head = s->lru_next;
    }
    if (s->lru_next != nullptr) {
        s->lru_next->lru_prev = s->lru_prev;
    } else {
        srv->lru_tail = s->lru_prev;
    }
    s->lru_prev = nullptr;
    s->lru_next = nullptr;
}

static void udp_session_lru_push_head(ss_udp_server_t *srv, ss_udp_session_t *s) {
    s->lru_prev = nullptr;
    s->lru_next = srv->lru_head;
    if (srv->lru_head != nullptr) {
        srv->lru_head->lru_prev = s;
    } else {
        srv->lru_tail = s;
    }
    srv->lru_head = s;
}

static void udp_session_touch(ss_udp_server_t *srv, ss_udp_session_t *s) {
    s->last_activity_ms = ss_now_ms();
    if (srv->lru_head != s) {
        udp_session_lru_unlink(srv, s);
        udp_session_lru_push_head(srv, s);
    }
}

static void udp_session_destroy(ss_udp_session_t *s) {
    if (s == nullptr) {
        return;
    }
    ss_udp_server_t *srv = s->srv;

    while (s->dns_head != nullptr) {
        ss_udp_dns_ctx_t *ctx = s->dns_head;
        s->dns_head = ctx->next;
        if (ctx->req != nullptr) {
            ss_dns_cancel(ctx->req);
        }
        free(ctx->payload);
        free(ctx);
    }

    if (s->remote_fd4 >= 0) {
        ss_evloop_del(srv->loop, s->remote_fd4);
        close(s->remote_fd4);
        s->remote_fd4 = -1;
    }
    if (s->remote_fd6 >= 0) {
        ss_evloop_del(srv->loop, s->remote_fd6);
        close(s->remote_fd6);
        s->remote_fd6 = -1;
    }

    if (s->hash_prev != nullptr) {
        s->hash_prev->hash_next = s->hash_next;
    } else {
        srv->buckets[s->bucket] = s->hash_next;
    }
    if (s->hash_next != nullptr) {
        s->hash_next->hash_prev = s->hash_prev;
    }

    udp_session_lru_unlink(srv, s);
    srv->num_sessions--;

    LOG_D("UDP session closed %s (active=%zu)", s->client_str, srv->num_sessions);
    free(s);
}

static void udp_on_remote_read([[maybe_unused]] ss_evloop_t *loop,
                               int fd,
                               [[maybe_unused]] uint32_t events,
                               void *udata) {
    ss_udp_session_t *sess = udata;
    ss_udp_server_t *srv = sess->srv;

    for (;;) {
        struct sockaddr_storage src_sa = {};
        socklen_t src_len = sizeof(src_sa);
        ssize_t n = recvfrom(fd, srv->pkt_buf, SS_UDP_MAX_PKT, 0,
                             (struct sockaddr *)&src_sa, &src_len);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            LOG_D("UDP remote recvfrom error for %s: %s", sess->client_str, strerror(errno));
            break;
        }

        ss_addr_t src_addr = {};
        if (!ss_addr_from_sockaddr((const struct sockaddr *)&src_sa, &src_addr)) {
            continue;
        }

        size_t cipher_len = 0;
        if (sess->is_2022) {
            if (sess->server_packet_id == UINT64_MAX) {
                if (RAND_bytes(sess->server_session_id, sizeof(sess->server_session_id)) != 1) {
                    continue;
                }
                sess->server_packet_id = 0;
            }
            uint64_t pkt_id = sess->server_packet_id++;
            if (ss_aead2022_udp_encrypt_server(srv->crypto,
                                               sess->server_session_id,
                                               pkt_id,
                                               sess->client_session_id,
                                               &src_addr,
                                               srv->pkt_buf, (size_t)n,
                                               srv->out_buf, sizeof(srv->out_buf),
                                               &cipher_len) != SS_CRYPTO_OK) {
                LOG_W("UDP SIP022 encrypt failed for %s", sess->client_str);
                continue;
            }
        } else {
            size_t hdr_len = 0;
            if (!ss_addr_serialize(&src_addr, srv->plain_buf, sizeof(srv->plain_buf), &hdr_len) ||
                hdr_len + (size_t)n > sizeof(srv->plain_buf)) {
                continue;
            }
            memcpy(srv->plain_buf + hdr_len, srv->pkt_buf, (size_t)n);

            if (ss_aead_udp_encrypt(srv->crypto,
                                    srv->plain_buf, hdr_len + (size_t)n,
                                    srv->out_buf, sizeof(srv->out_buf),
                                    &cipher_len) != SS_CRYPTO_OK) {
                LOG_W("UDP AEAD encrypt failed for %s", sess->client_str);
                continue;
            }
        }

        ssize_t sent = sendto(srv->listen_fd, srv->out_buf, cipher_len, 0,
                              (const struct sockaddr *)&sess->client_sa, sess->client_sa_len);
        if (sent < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
            LOG_D("UDP sendto client %s failed: %s", sess->client_str, strerror(errno));
        }

        udp_session_touch(srv, sess);
    }
}

[[nodiscard]] static int udp_session_get_remote_fd(ss_udp_session_t *sess, int family) {
    int *slot = nullptr;
    if (family == AF_INET) {
        slot = &sess->remote_fd4;
    } else if (family == AF_INET6) {
        slot = &sess->remote_fd6;
    } else {
        return -1;
    }

    if (*slot >= 0) {
        return *slot;
    }

    int fd = socket(family, SOCK_DGRAM, 0);
    if (fd < 0) {
        return -1;
    }
    if (!ss_set_nonblock_cloexec(fd) ||
        !ss_evloop_add(sess->srv->loop, fd, SS_EV_READ, udp_on_remote_read, sess)) {
        close(fd);
        return -1;
    }

    *slot = fd;
    return fd;
}

static void udp_session_send_remote(ss_udp_session_t *sess,
                                    const struct sockaddr *dst, socklen_t dst_len,
                                    const uint8_t *payload, size_t payload_len) {
    int rfd = udp_session_get_remote_fd(sess, dst->sa_family);
    if (rfd < 0) {
        LOG_W("UDP failed to create remote socket (family=%d) for %s",
              dst->sa_family, sess->client_str);
        return;
    }
    ssize_t sent = sendto(rfd, payload, payload_len, 0, dst, dst_len);
    if (sent < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
        LOG_D("UDP sendto remote failed for %s: %s", sess->client_str, strerror(errno));
    }
}

[[nodiscard]] static ss_udp_session_t *udp_session_alloc(ss_udp_server_t *srv,
                                                         size_t bucket,
                                                         const struct sockaddr_storage *client_sa,
                                                         socklen_t client_sa_len) {
    if (srv->num_sessions >= srv->max_sessions && srv->lru_tail != nullptr) {
        udp_session_destroy(srv->lru_tail);
    }

    ss_udp_session_t *s = calloc(1, sizeof(*s));
    if (s == nullptr) {
        return nullptr;
    }
    s->srv = srv;
    memcpy(&s->client_sa, client_sa, client_sa_len);
    s->client_sa_len = client_sa_len;
    s->remote_fd4 = -1;
    s->remote_fd6 = -1;
    s->last_activity_ms = ss_now_ms();
    s->bucket = bucket;
    ss_sockaddr_format((const struct sockaddr *)client_sa, s->client_str, sizeof(s->client_str));

    s->hash_next = srv->buckets[bucket];
    if (srv->buckets[bucket] != nullptr) {
        srv->buckets[bucket]->hash_prev = s;
    }
    srv->buckets[bucket] = s;

    udp_session_lru_push_head(srv, s);
    srv->num_sessions++;
    return s;
}

[[nodiscard]] static ss_udp_session_t *udp_session_find_or_create_2017(
    ss_udp_server_t *srv,
    const struct sockaddr_storage *client_sa,
    socklen_t client_sa_len) {
    size_t bucket = sockaddr_hash(client_sa);
    for (ss_udp_session_t *s = srv->buckets[bucket]; s != nullptr; s = s->hash_next) {
        if (!s->is_2022 && sockaddr_equal(&s->client_sa, client_sa)) {
            udp_session_touch(srv, s);
            return s;
        }
    }

    ss_udp_session_t *s = udp_session_alloc(srv, bucket, client_sa, client_sa_len);
    if (s != nullptr) {
        LOG_D("UDP session created %s (active=%zu)", s->client_str, srv->num_sessions);
    }
    return s;
}

[[nodiscard]] static ss_udp_session_t *udp_session_find_or_create_2022(
    ss_udp_server_t *srv,
    const ss_udp2022_meta_t *meta,
    const struct sockaddr_storage *client_sa,
    socklen_t client_sa_len,
    bool *is_replay) {
    *is_replay = false;
    size_t bucket = session_id_hash(meta->client_session_id);
    for (ss_udp_session_t *s = srv->buckets[bucket]; s != nullptr; s = s->hash_next) {
        if (s->is_2022 && memcmp(s->client_session_id, meta->client_session_id, 8) == 0) {
            if (ss_udp_window_is_replay(&s->replay_win, meta->packet_id)) {
                *is_replay = true;
                return nullptr;
            }
            if (!sockaddr_equal(&s->client_sa, client_sa)) {
                memcpy(&s->client_sa, client_sa, client_sa_len);
                s->client_sa_len = client_sa_len;
                ss_sockaddr_format((const struct sockaddr *)client_sa, s->client_str, sizeof(s->client_str));
            }
            udp_session_touch(srv, s);
            return s;
        }
    }

    ss_udp_session_t *s = udp_session_alloc(srv, bucket, client_sa, client_sa_len);
    if (s == nullptr) {
        return nullptr;
    }
    s->is_2022 = true;
    memcpy(s->client_session_id, meta->client_session_id, 8);
    if (RAND_bytes(s->server_session_id, sizeof(s->server_session_id)) != 1) {
        udp_session_destroy(s);
        return nullptr;
    }
    s->server_packet_id = 0;
    ss_udp_window_init(&s->replay_win);
    [[maybe_unused]] bool ignored = ss_udp_window_is_replay(&s->replay_win, meta->packet_id);

    LOG_D("UDP SIP022 session created %s (active=%zu)", s->client_str, srv->num_sessions);
    return s;
}

static void udp_on_dns_done(int status,
                            const struct sockaddr_storage *addrs,
                            const socklen_t *addr_lens,
                            size_t naddrs,
                            void *udata) {
    ss_udp_dns_ctx_t *ctx = udata;
    ss_udp_session_t *sess = ctx->sess;

    if (ctx->prev != nullptr) {
        ctx->prev->next = ctx->next;
    } else {
        sess->dns_head = ctx->next;
    }
    if (ctx->next != nullptr) {
        ctx->next->prev = ctx->prev;
    }

    if (status == 0 && naddrs > 0) {
        udp_session_send_remote(sess,
                                (const struct sockaddr *)&addrs[0], addr_lens[0],
                                ctx->payload, ctx->payload_len);
        udp_session_touch(sess->srv, sess);
    } else {
        LOG_W("UDP DNS failed for %s: %s", sess->client_str, gai_strerror(status));
    }

    free(ctx->payload);
    free(ctx);
}

static void udp_forward_packet(ss_udp_server_t *srv, ss_udp_session_t *sess,
                               const ss_addr_t *target,
                               const uint8_t *payload, size_t payload_len) {
    if (target->atyp == SS_ATYP_DOMAIN) {
        ss_udp_dns_ctx_t *ctx = calloc(1, sizeof(*ctx));
        if (ctx == nullptr) {
            return;
        }
        if (payload_len > 0) {
            ctx->payload = malloc(payload_len);
            if (ctx->payload == nullptr) {
                free(ctx);
                return;
            }
            memcpy(ctx->payload, payload, payload_len);
        }
        ctx->payload_len = payload_len;
        ctx->sess = sess;
        ctx->req = ss_dns_resolve(srv->dns, target->host.domain, target->port,
                                  SOCK_DGRAM, udp_on_dns_done, ctx);
        if (ctx->req == nullptr) {
            free(ctx->payload);
            free(ctx);
            return;
        }
        ctx->next = sess->dns_head;
        if (sess->dns_head != nullptr) {
            sess->dns_head->prev = ctx;
        }
        sess->dns_head = ctx;
    } else {
        struct sockaddr_storage dst_sa = {};
        socklen_t dst_len = 0;
        if (ss_addr_to_sockaddr(target, &dst_sa, &dst_len)) {
            udp_session_send_remote(sess, (const struct sockaddr *)&dst_sa, dst_len,
                                    payload, payload_len);
        }
    }
}

static void udp_on_client_read([[maybe_unused]] ss_evloop_t *loop,
                               int fd,
                               [[maybe_unused]] uint32_t events,
                               void *udata) {
    ss_udp_server_t *srv = udata;

    for (;;) {
        struct sockaddr_storage client_sa = {};
        socklen_t client_len = sizeof(client_sa);
        ssize_t n = recvfrom(fd, srv->pkt_buf, SS_UDP_MAX_PKT, 0,
                             (struct sockaddr *)&client_sa, &client_len);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            LOG_W("UDP listen recvfrom error: %s", strerror(errno));
            break;
        }
        if (n == 0) {
            continue;
        }

        if (srv->crypto->info->is_aead2022) {
            ss_udp2022_meta_t meta = {};
            size_t payload_len = 0;
            ss_crypto_err_t dec = ss_aead2022_udp_decrypt_client(
                srv->crypto, srv->pkt_buf, (size_t)n,
                &meta, srv->plain_buf, sizeof(srv->plain_buf), &payload_len);
            if (dec != SS_CRYPTO_OK) {
                char cstr[64] = {};
                ss_sockaddr_format((const struct sockaddr *)&client_sa, cstr, sizeof(cstr));
                LOG_W("UDP [:%u] SIP022 reject %s: %s",
                      (unsigned)srv->bound_port, cstr, ss_crypto_err_str(dec));
                continue;
            }

            bool is_replay = false;
            ss_udp_session_t *sess = udp_session_find_or_create_2022(
                srv, &meta, &client_sa, client_len, &is_replay);
            if (is_replay) {
                char cstr[64] = {};
                ss_sockaddr_format((const struct sockaddr *)&client_sa, cstr, sizeof(cstr));
                LOG_W("UDP SIP022 replay dropped from %s (packet_id=%llu)",
                      cstr, (unsigned long long)meta.packet_id);
                continue;
            }
            if (sess == nullptr) {
                continue;
            }

            udp_forward_packet(srv, sess, &meta.target, srv->plain_buf, payload_len);
        } else {
            size_t plain_len = 0;
            ss_crypto_err_t dec = ss_aead_udp_decrypt(
                srv->crypto, srv->replay, srv->pkt_buf, (size_t)n,
                srv->plain_buf, sizeof(srv->plain_buf), &plain_len);
            if (dec != SS_CRYPTO_OK) {
                char cstr[64] = {};
                ss_sockaddr_format((const struct sockaddr *)&client_sa, cstr, sizeof(cstr));
                LOG_W("UDP reject %s: %s", cstr, ss_crypto_err_str(dec));
                continue;
            }

            ss_addr_t target = {};
            size_t consumed = 0;
            if (ss_addr_parse(srv->plain_buf, plain_len, &target, &consumed) != SS_ADDR_OK) {
                LOG_W("UDP invalid target header");
                continue;
            }

            ss_udp_session_t *sess = udp_session_find_or_create_2017(srv, &client_sa, client_len);
            if (sess == nullptr) {
                continue;
            }

            udp_forward_packet(srv, sess, &target,
                               srv->plain_buf + consumed, plain_len - consumed);
        }
    }
}

[[nodiscard]] static int bind_udp_listener_once(const char *bind_addr,
                                                uint16_t bind_port,
                                                uint16_t *actual_port) {
    struct addrinfo hints = {
        .ai_family = AF_UNSPEC,
        .ai_socktype = SOCK_DGRAM,
        .ai_flags = AI_PASSIVE,
    };
    char port_str[16] = {};
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)bind_port);

    struct addrinfo *res = nullptr;
    int rc = getaddrinfo(bind_addr, port_str, &hints, &res);
    if (rc != 0 || res == nullptr) {
        LOG_E("UDP getaddrinfo(%s:%u) failed: %s",
              bind_addr ? bind_addr : "*", (unsigned)bind_port, gai_strerror(rc));
        return -1;
    }

    int fd = -1;
    for (struct addrinfo *ai = res; ai != nullptr; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) {
            continue;
        }
        int on = 1;
        (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
        if (ai->ai_family == AF_INET6) {
            const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)ai->ai_addr;
            if (IN6_IS_ADDR_UNSPECIFIED(&sin6->sin6_addr)) {
                int off = 0;
                (void)setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off));
            }
        }
        if (!ss_set_nonblock_cloexec(fd)) {
            close(fd);
            fd = -1;
            continue;
        }
        if (bind(fd, ai->ai_addr, ai->ai_addrlen) == 0) {
            struct sockaddr_storage bound = {};
            socklen_t blen = sizeof(bound);
            if (getsockname(fd, (struct sockaddr *)&bound, &blen) == 0) {
                if (bound.ss_family == AF_INET) {
                    *actual_port = ntohs(((struct sockaddr_in *)&bound)->sin_port);
                } else if (bound.ss_family == AF_INET6) {
                    *actual_port = ntohs(((struct sockaddr_in6 *)&bound)->sin6_port);
                }
            } else {
                *actual_port = bind_port;
            }
            break;
        }
        close(fd);
        fd = -1;
    }

    freeaddrinfo(res);
    return fd;
}

[[nodiscard]] static int bind_udp_listener(const char *bind_addr,
                                           uint16_t bind_port,
                                           uint16_t *actual_port) {
    int fd = bind_udp_listener_once(bind_addr, bind_port, actual_port);
    if (fd < 0 && bind_addr != nullptr && strcmp(bind_addr, "::") == 0) {
        LOG_W("UDP failed to bind dual-stack [::]:%u, falling back to 0.0.0.0:%u",
              (unsigned)bind_port, (unsigned)bind_port);
        fd = bind_udp_listener_once("0.0.0.0", bind_port, actual_port);
    }
    if (fd < 0) {
        LOG_E("UDP failed to bind on %s:%u: %s",
              bind_addr ? bind_addr : "*", (unsigned)bind_port, strerror(errno));
    }
    return fd;
}

ss_udp_server_t *ss_udp_server_create(ss_evloop_t *loop,
                                      ss_dns_t *dns,
                                      const ss_crypto_t *crypto,
                                      ss_replay_filter_t *replay,
                                      const char *bind_addr,
                                      uint16_t bind_port,
                                      int timeout_sec,
                                      size_t max_sessions) {
    if (loop == nullptr || dns == nullptr || crypto == nullptr) {
        return nullptr;
    }

    ss_udp_server_t *srv = calloc(1, sizeof(*srv));
    if (srv == nullptr) {
        return nullptr;
    }
    srv->loop = loop;
    srv->dns = dns;
    srv->crypto = crypto;
    srv->replay = replay;
    srv->listen_fd = -1;
    srv->timeout_ms = (timeout_sec > 0 ? (uint64_t)timeout_sec : SS_UDP_DEFAULT_TIMEOUT_SEC) * 1'000ULL;
    if (crypto->info->is_aead2022 && srv->timeout_ms < SS_UDP_2022_MIN_TIMEOUT_MS) {
        srv->timeout_ms = SS_UDP_2022_MIN_TIMEOUT_MS;
    }
    srv->max_sessions = max_sessions ? max_sessions : 1'024;

    srv->listen_fd = bind_udp_listener(bind_addr, bind_port, &srv->bound_port);
    if (srv->listen_fd < 0) {
        free(srv);
        return nullptr;
    }

    if (!ss_evloop_add(loop, srv->listen_fd, SS_EV_READ, udp_on_client_read, srv)) {
        close(srv->listen_fd);
        free(srv);
        return nullptr;
    }

    return srv;
}

void ss_udp_server_destroy(ss_udp_server_t *srv) {
    if (srv == nullptr) {
        return;
    }
    if (srv->listen_fd >= 0) {
        ss_evloop_del(srv->loop, srv->listen_fd);
        close(srv->listen_fd);
        srv->listen_fd = -1;
    }
    while (srv->lru_head != nullptr) {
        udp_session_destroy(srv->lru_head);
    }
    free(srv);
}

void ss_udp_server_tick(ss_udp_server_t *srv, uint64_t now_ms) {
    if (srv == nullptr) {
        return;
    }
    while (srv->lru_tail != nullptr) {
        ss_udp_session_t *s = srv->lru_tail;
        if (now_ms >= s->last_activity_ms && (now_ms - s->last_activity_ms) >= srv->timeout_ms) {
            udp_session_destroy(s);
        } else {
            break;
        }
    }
}

uint16_t ss_udp_server_port(const ss_udp_server_t *srv) {
    return (srv != nullptr) ? srv->bound_port : 0;
}

size_t ss_udp_server_active_sessions(const ss_udp_server_t *srv) {
    return (srv != nullptr) ? srv->num_sessions : 0;
}
