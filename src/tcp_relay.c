#include "tcp_relay.h"
#include "addr.h"
#include "buffer.h"
#include "log.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static constexpr uint64_t SS_TCP_HANDSHAKE_TIMEOUT_MS = 15'000ULL;
static constexpr uint64_t SS_TCP_CONNECT_TIMEOUT_MS   = 15'000ULL;
static constexpr size_t   SS_TCP_IO_CHUNK             = 16'384;

typedef enum : uint8_t {
    TCP_STATE_HANDSHAKE = 0,
    TCP_STATE_RESOLVING,
    TCP_STATE_CONNECTING,
    TCP_STATE_STREAMING,
} tcp_state_t;

typedef enum : int8_t {
    HANDSHAKE_ERR     = -1,
    HANDSHAKE_WAIT    =  0,
    HANDSHAKE_DNS     =  1,
    HANDSHAKE_CONNECT =  2,
} tcp_handshake_res_t;

typedef struct ss_tcp_conn {
    ss_tcp_server_t *srv;
    tcp_state_t state;

    int client_fd;
    int remote_fd;
    char client_str[64];
    char target_str[300];

    ss_aead_stream_t stream;
    ss_buf_t c2r_cipher;
    ss_buf_t c2r_plain;
    ss_buf_t r2c_cipher;

    ss_addr_t target;
    ss_dns_req_t *dns_req;
    struct sockaddr_storage addrs[SS_DNS_MAX_ADDRS];
    socklen_t addr_lens[SS_DNS_MAX_ADDRS];
    size_t naddrs;
    size_t addr_idx;

    bool client_eof;
    bool remote_eof;
    bool client_wr_closed;
    bool remote_wr_closed;
    bool client_read_paused;
    bool remote_read_paused;

    uint64_t last_activity_ms;

    struct ss_tcp_conn *prev;
    struct ss_tcp_conn *next;
} ss_tcp_conn_t;

struct ss_tcp_server {
    ss_evloop_t *loop;
    ss_dns_t *dns;
    const ss_crypto_t *crypto;
    ss_replay_filter_t *replay;

    int listen_fd;
    uint16_t bound_port;
    uint64_t idle_timeout_ms;
    size_t max_conns;

    ss_tcp_conn_t *conns_head;
    size_t num_conns;
};

static void tcp_on_client_ev(ss_evloop_t *loop, int fd, uint32_t events, void *udata);
static void tcp_on_remote_ev(ss_evloop_t *loop, int fd, uint32_t events, void *udata);
static void tcp_start_connect(ss_tcp_conn_t *conn);

static void set_tcp_nodelay(int fd) {
    int on = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
}

static void tcp_conn_close(ss_tcp_conn_t *conn) {
    if (conn == nullptr) {
        return;
    }
    ss_tcp_server_t *srv = conn->srv;

    if (conn->dns_req != nullptr) {
        ss_dns_cancel(conn->dns_req);
        conn->dns_req = nullptr;
    }
    if (conn->client_fd >= 0) {
        ss_evloop_del(srv->loop, conn->client_fd);
        close(conn->client_fd);
        conn->client_fd = -1;
    }
    if (conn->remote_fd >= 0) {
        ss_evloop_del(srv->loop, conn->remote_fd);
        close(conn->remote_fd);
        conn->remote_fd = -1;
    }

    if (conn->prev != nullptr) {
        conn->prev->next = conn->next;
    } else {
        srv->conns_head = conn->next;
    }
    if (conn->next != nullptr) {
        conn->next->prev = conn->prev;
    }
    srv->num_conns--;

    LOG_D("TCP closed %s -> %s (active=%zu)",
          conn->client_str,
          conn->target_str[0] ? conn->target_str : "<handshake>",
          srv->num_conns);

    ss_aead_stream_free(&conn->stream);
    ss_buf_free(&conn->c2r_cipher);
    ss_buf_free(&conn->c2r_plain);
    ss_buf_free(&conn->r2c_cipher);
    free(conn);
}

static void tcp_update_events(ss_tcp_conn_t *conn) {
    if (conn->state == TCP_STATE_STREAMING &&
        conn->client_eof && conn->remote_eof &&
        ss_buf_len(&conn->c2r_plain) == 0 &&
        ss_buf_len(&conn->r2c_cipher) == 0) {
        tcp_conn_close(conn);
        return;
    }

    size_t c2r_queued = ss_buf_len(&conn->c2r_plain) + ss_buf_len(&conn->c2r_cipher);
    if (!conn->client_read_paused && c2r_queued >= SS_BUF_HIGH_WATER) {
        conn->client_read_paused = true;
    } else if (conn->client_read_paused && c2r_queued <= SS_BUF_LOW_WATER) {
        conn->client_read_paused = false;
    }

    size_t r2c_queued = ss_buf_len(&conn->r2c_cipher);
    if (!conn->remote_read_paused && r2c_queued >= SS_BUF_HIGH_WATER) {
        conn->remote_read_paused = true;
    } else if (conn->remote_read_paused && r2c_queued <= SS_BUF_LOW_WATER) {
        conn->remote_read_paused = false;
    }

    if (conn->client_fd >= 0) {
        uint32_t cev = SS_EV_NONE;
        if (!conn->client_eof && !conn->client_read_paused) {
            cev |= SS_EV_READ;
        }
        if (ss_buf_len(&conn->r2c_cipher) > 0) {
            cev |= SS_EV_WRITE;
        }
        if (!ss_evloop_mod(conn->srv->loop, conn->client_fd, cev)) {
            tcp_conn_close(conn);
            return;
        }
    }

    if (conn->remote_fd >= 0) {
        uint32_t rev = SS_EV_NONE;
        if (conn->state == TCP_STATE_CONNECTING) {
            rev = SS_EV_WRITE;
        } else if (conn->state == TCP_STATE_STREAMING) {
            if (!conn->remote_eof && !conn->remote_read_paused) {
                rev |= SS_EV_READ;
            }
            if (ss_buf_len(&conn->c2r_plain) > 0) {
                rev |= SS_EV_WRITE;
            }
        }
        if (!ss_evloop_mod(conn->srv->loop, conn->remote_fd, rev)) {
            tcp_conn_close(conn);
            return;
        }
    }
}

[[nodiscard]] static bool tcp_flush_to_remote(ss_tcp_conn_t *conn) {
    while (ss_buf_len(&conn->c2r_plain) > 0) {
        ssize_t n = send(conn->remote_fd,
                         ss_buf_read_ptr(&conn->c2r_plain),
                         ss_buf_len(&conn->c2r_plain),
                         0);
        if (n > 0) {
            ss_buf_consume(&conn->c2r_plain, (size_t)n);
            conn->last_activity_ms = ss_now_ms();
        } else if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            return false;
        } else {
            break;
        }
    }

    if (ss_buf_len(&conn->c2r_plain) == 0 && conn->client_eof && !conn->remote_wr_closed) {
        (void)shutdown(conn->remote_fd, SHUT_WR);
        conn->remote_wr_closed = true;
    }
    return true;
}

[[nodiscard]] static bool tcp_flush_to_client(ss_tcp_conn_t *conn) {
    while (ss_buf_len(&conn->r2c_cipher) > 0) {
        ssize_t n = send(conn->client_fd,
                         ss_buf_read_ptr(&conn->r2c_cipher),
                         ss_buf_len(&conn->r2c_cipher),
                         0);
        if (n > 0) {
            ss_buf_consume(&conn->r2c_cipher, (size_t)n);
            conn->last_activity_ms = ss_now_ms();
        } else if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            return false;
        } else {
            break;
        }
    }

    if (ss_buf_len(&conn->r2c_cipher) == 0 && conn->remote_eof && !conn->client_wr_closed) {
        (void)shutdown(conn->client_fd, SHUT_WR);
        conn->client_wr_closed = true;
    }
    return true;
}

static void tcp_on_connected(ss_tcp_conn_t *conn) {
    conn->state = TCP_STATE_STREAMING;
    conn->last_activity_ms = ss_now_ms();
    LOG_D("TCP connected %s -> %s", conn->client_str, conn->target_str);

    if (!tcp_flush_to_remote(conn)) {
        tcp_conn_close(conn);
        return;
    }
    tcp_update_events(conn);
}

static void tcp_start_connect(ss_tcp_conn_t *conn) {
    if (conn->remote_fd >= 0) {
        ss_evloop_del(conn->srv->loop, conn->remote_fd);
        close(conn->remote_fd);
        conn->remote_fd = -1;
    }

    while (conn->addr_idx < conn->naddrs) {
        const struct sockaddr *sa = (const struct sockaddr *)&conn->addrs[conn->addr_idx];
        socklen_t sa_len = conn->addr_lens[conn->addr_idx];
        conn->addr_idx++;

        int fd = socket(sa->sa_family, SOCK_STREAM, 0);
        if (fd < 0) {
            continue;
        }
        if (!ss_set_nonblock_cloexec(fd)) {
            close(fd);
            continue;
        }
        set_tcp_nodelay(fd);

        int rc = connect(fd, sa, sa_len);
        if (rc == 0) {
            conn->remote_fd = fd;
            if (!ss_evloop_add(conn->srv->loop, fd, SS_EV_READ, tcp_on_remote_ev, conn)) {
                close(fd);
                conn->remote_fd = -1;
                tcp_conn_close(conn);
                return;
            }
            tcp_on_connected(conn);
            return;
        }
        if (errno == EINPROGRESS) {
            conn->remote_fd = fd;
            conn->state = TCP_STATE_CONNECTING;
            conn->last_activity_ms = ss_now_ms();
            if (!ss_evloop_add(conn->srv->loop, fd, SS_EV_WRITE, tcp_on_remote_ev, conn)) {
                close(fd);
                conn->remote_fd = -1;
                tcp_conn_close(conn);
                return;
            }
            tcp_update_events(conn);
            return;
        }

        LOG_D("TCP connect immediate failure to %s: %s", conn->target_str, strerror(errno));
        close(fd);
    }

    LOG_W("TCP failed to connect %s -> %s", conn->client_str, conn->target_str);
    tcp_conn_close(conn);
}

static void tcp_on_dns_done(int status,
                            const struct sockaddr_storage *addrs,
                            const socklen_t *addr_lens,
                            size_t naddrs,
                            void *udata) {
    ss_tcp_conn_t *conn = udata;
    conn->dns_req = nullptr;

    if (status != 0 || naddrs == 0) {
        LOG_W("TCP DNS failed for %s (from %s): %s",
              conn->target_str, conn->client_str, gai_strerror(status));
        tcp_conn_close(conn);
        return;
    }

    if (naddrs > SS_DNS_MAX_ADDRS) {
        naddrs = SS_DNS_MAX_ADDRS;
    }
    memcpy(conn->addrs, addrs, naddrs * sizeof(addrs[0]));
    memcpy(conn->addr_lens, addr_lens, naddrs * sizeof(addr_lens[0]));
    conn->naddrs = naddrs;
    conn->addr_idx = 0;

    tcp_start_connect(conn);
}

[[nodiscard]] static tcp_handshake_res_t tcp_try_handshake(ss_tcp_conn_t *conn) {
    if (conn->srv->crypto->info->is_aead2022) {
        if (!conn->stream.has_2022_target) {
            if (conn->client_eof) {
                LOG_W("TCP incomplete SIP022 handshake from %s", conn->client_str);
                return HANDSHAKE_ERR;
            }
            return HANDSHAKE_WAIT;
        }
        conn->target = conn->stream.target_2022;
    } else {
        size_t consumed = 0;
        ss_addr_status_t rc = ss_addr_parse(ss_buf_read_ptr(&conn->c2r_plain),
                                            ss_buf_len(&conn->c2r_plain),
                                            &conn->target, &consumed);
        if (rc == SS_ADDR_INVALID) {
            LOG_W("TCP invalid target address header from %s", conn->client_str);
            return HANDSHAKE_ERR;
        }
        if (rc == SS_ADDR_INCOMPLETE) {
            if (conn->client_eof || ss_buf_len(&conn->c2r_plain) > SS_ADDR_MAX_HEADER_LEN) {
                LOG_W("TCP incomplete target address header from %s", conn->client_str);
                return HANDSHAKE_ERR;
            }
            return HANDSHAKE_WAIT;
        }
        ss_buf_consume(&conn->c2r_plain, consumed);
    }

    ss_addr_format(&conn->target, conn->target_str, sizeof(conn->target_str));
    LOG_I("TCP [:%u] %s -> %s", (unsigned)conn->srv->bound_port, conn->client_str, conn->target_str);

    if (conn->target.atyp == SS_ATYP_DOMAIN) {
        conn->state = TCP_STATE_RESOLVING;
        conn->last_activity_ms = ss_now_ms();
        conn->dns_req = ss_dns_resolve(conn->srv->dns,
                                       conn->target.host.domain,
                                       conn->target.port,
                                       SOCK_STREAM,
                                       tcp_on_dns_done,
                                       conn);
        if (conn->dns_req == nullptr) {
            LOG_E("TCP failed to enqueue DNS for %s", conn->target_str);
            return HANDSHAKE_ERR;
        }
        return HANDSHAKE_DNS;
    }

    if (!ss_addr_to_sockaddr(&conn->target, &conn->addrs[0], &conn->addr_lens[0])) {
        return HANDSHAKE_ERR;
    }
    conn->naddrs = 1;
    conn->addr_idx = 0;
    return HANDSHAKE_CONNECT;
}

static void tcp_on_client_ev([[maybe_unused]] ss_evloop_t *loop,
                             [[maybe_unused]] int fd,
                             uint32_t events,
                             void *udata) {
    ss_tcp_conn_t *conn = udata;

    if ((events & SS_EV_ERR) != 0) {
        tcp_conn_close(conn);
        return;
    }

    if ((events & SS_EV_WRITE) != 0 && !tcp_flush_to_client(conn)) {
        tcp_conn_close(conn);
        return;
    }

    if ((events & SS_EV_READ) != 0) {
        while (!conn->client_eof) {
            size_t queued = ss_buf_len(&conn->c2r_plain) + ss_buf_len(&conn->c2r_cipher);
            if (queued >= SS_BUF_HIGH_WATER) {
                break;
            }
            if (!ss_buf_reserve(&conn->c2r_cipher, SS_TCP_IO_CHUNK)) {
                tcp_conn_close(conn);
                return;
            }

            ssize_t n = recv(conn->client_fd, ss_buf_write_ptr(&conn->c2r_cipher), SS_TCP_IO_CHUNK, 0);
            if (n > 0) {
                ss_buf_commit(&conn->c2r_cipher, (size_t)n);
                conn->last_activity_ms = ss_now_ms();

                ss_crypto_err_t dec = ss_aead_stream_decrypt(&conn->stream,
                                                             &conn->c2r_cipher,
                                                             &conn->c2r_plain,
                                                             conn->srv->replay);
                if (dec != SS_CRYPTO_OK) {
                    LOG_W("TCP [:%u] reject %s: %s",
                          (unsigned)conn->srv->bound_port, conn->client_str, ss_crypto_err_str(dec));
                    tcp_conn_close(conn);
                    return;
                }

                if (conn->state == TCP_STATE_HANDSHAKE) {
                    tcp_handshake_res_t hrc = tcp_try_handshake(conn);
                    if (hrc == HANDSHAKE_ERR) {
                        tcp_conn_close(conn);
                        return;
                    }
                    if (hrc == HANDSHAKE_CONNECT) {
                        tcp_start_connect(conn);
                        return;
                    }
                } else if (conn->state == TCP_STATE_STREAMING && !tcp_flush_to_remote(conn)) {
                    tcp_conn_close(conn);
                    return;
                }
            } else if (n == 0) {
                conn->client_eof = true;
                if (conn->state == TCP_STATE_HANDSHAKE) {
                    tcp_conn_close(conn);
                    return;
                }
                if (conn->state == TCP_STATE_STREAMING &&
                    ss_buf_len(&conn->c2r_plain) == 0 &&
                    !conn->remote_wr_closed) {
                    (void)shutdown(conn->remote_fd, SHUT_WR);
                    conn->remote_wr_closed = true;
                }
                break;
            } else {
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                tcp_conn_close(conn);
                return;
            }
        }
    }

    tcp_update_events(conn);
}

static void tcp_on_remote_ev([[maybe_unused]] ss_evloop_t *loop,
                             [[maybe_unused]] int fd,
                             uint32_t events,
                             void *udata) {
    ss_tcp_conn_t *conn = udata;

    if (conn->state == TCP_STATE_CONNECTING) {
        int err = 0;
        socklen_t errlen = sizeof(err);
        if (getsockopt(conn->remote_fd, SOL_SOCKET, SO_ERROR, &err, &errlen) < 0 ||
            err != 0 || (events & SS_EV_ERR) != 0) {
            LOG_D("TCP connect error to %s: %s",
                  conn->target_str, strerror(err ? err : ECONNREFUSED));
            tcp_start_connect(conn);
            return;
        }
        tcp_on_connected(conn);
        return;
    }

    if ((events & SS_EV_ERR) != 0) {
        tcp_conn_close(conn);
        return;
    }

    if ((events & SS_EV_WRITE) != 0 && !tcp_flush_to_remote(conn)) {
        tcp_conn_close(conn);
        return;
    }

    if ((events & SS_EV_READ) != 0) {
        uint8_t plain_tmp[SS_TCP_IO_CHUNK];
        while (!conn->remote_eof) {
            if (ss_buf_len(&conn->r2c_cipher) >= SS_BUF_HIGH_WATER) {
                break;
            }
            ssize_t n = recv(conn->remote_fd, plain_tmp, sizeof(plain_tmp), 0);
            if (n > 0) {
                conn->last_activity_ms = ss_now_ms();
                if (ss_aead_stream_encrypt(&conn->stream, plain_tmp, (size_t)n,
                                           &conn->r2c_cipher) != SS_CRYPTO_OK) {
                    LOG_E("TCP AEAD encrypt failed for %s", conn->client_str);
                    tcp_conn_close(conn);
                    return;
                }
                if (!tcp_flush_to_client(conn)) {
                    tcp_conn_close(conn);
                    return;
                }
            } else if (n == 0) {
                conn->remote_eof = true;
                if (ss_buf_len(&conn->r2c_cipher) == 0 && !conn->client_wr_closed) {
                    (void)shutdown(conn->client_fd, SHUT_WR);
                    conn->client_wr_closed = true;
                }
                break;
            } else {
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                tcp_conn_close(conn);
                return;
            }
        }
    }

    tcp_update_events(conn);
}

static void tcp_on_accept([[maybe_unused]] ss_evloop_t *loop,
                          int listen_fd,
                          [[maybe_unused]] uint32_t events,
                          void *udata) {
    ss_tcp_server_t *srv = udata;

    for (;;) {
        struct sockaddr_storage csa = {};
        socklen_t csa_len = sizeof(csa);
        int cfd = accept(listen_fd, (struct sockaddr *)&csa, &csa_len);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            LOG_W("TCP accept error: %s", strerror(errno));
            break;
        }

        if (srv->num_conns >= srv->max_conns) {
            LOG_W("TCP connection limit reached (%zu), rejecting client", srv->max_conns);
            close(cfd);
            continue;
        }

        if (!ss_set_nonblock_cloexec(cfd)) {
            close(cfd);
            continue;
        }
        set_tcp_nodelay(cfd);

        ss_tcp_conn_t *conn = calloc(1, sizeof(*conn));
        if (conn == nullptr) {
            close(cfd);
            continue;
        }
        conn->srv = srv;
        conn->state = TCP_STATE_HANDSHAKE;
        conn->client_fd = cfd;
        conn->remote_fd = -1;
        conn->last_activity_ms = ss_now_ms();
        ss_sockaddr_format((const struct sockaddr *)&csa, conn->client_str, sizeof(conn->client_str));

        if (!ss_aead_stream_init(&conn->stream, srv->crypto) ||
            !ss_buf_init(&conn->c2r_cipher, 4'096) ||
            !ss_buf_init(&conn->c2r_plain, 4'096) ||
            !ss_buf_init(&conn->r2c_cipher, 4'096) ||
            !ss_evloop_add(srv->loop, cfd, SS_EV_READ, tcp_on_client_ev, conn)) {
            ss_aead_stream_free(&conn->stream);
            ss_buf_free(&conn->c2r_cipher);
            ss_buf_free(&conn->c2r_plain);
            ss_buf_free(&conn->r2c_cipher);
            close(cfd);
            free(conn);
            continue;
        }

        conn->next = srv->conns_head;
        if (srv->conns_head != nullptr) {
            srv->conns_head->prev = conn;
        }
        srv->conns_head = conn;
        srv->num_conns++;

        LOG_D("TCP accepted %s (active=%zu)", conn->client_str, srv->num_conns);
    }
}

[[nodiscard]] static int bind_tcp_listener_once(const char *bind_addr,
                                                uint16_t bind_port,
                                                uint16_t *actual_port) {
    struct addrinfo hints = {
        .ai_family = AF_UNSPEC,
        .ai_socktype = SOCK_STREAM,
        .ai_flags = AI_PASSIVE,
    };
    char port_str[16] = {};
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)bind_port);

    struct addrinfo *res = nullptr;
    int rc = getaddrinfo(bind_addr, port_str, &hints, &res);
    if (rc != 0 || res == nullptr) {
        LOG_E("TCP getaddrinfo(%s:%u) failed: %s",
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
        if (bind(fd, ai->ai_addr, ai->ai_addrlen) == 0 && listen(fd, SOMAXCONN) == 0) {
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

[[nodiscard]] static int bind_tcp_listener(const char *bind_addr,
                                           uint16_t bind_port,
                                           uint16_t *actual_port) {
    int fd = bind_tcp_listener_once(bind_addr, bind_port, actual_port);
    if (fd < 0 && bind_addr != nullptr && strcmp(bind_addr, "::") == 0) {
        LOG_W("TCP failed to bind dual-stack [::]:%u, falling back to 0.0.0.0:%u",
              (unsigned)bind_port, (unsigned)bind_port);
        fd = bind_tcp_listener_once("0.0.0.0", bind_port, actual_port);
    }
    if (fd < 0) {
        LOG_E("TCP failed to bind/listen on %s:%u: %s",
              bind_addr ? bind_addr : "*", (unsigned)bind_port, strerror(errno));
    }
    return fd;
}

ss_tcp_server_t *ss_tcp_server_create(ss_evloop_t *loop,
                                      ss_dns_t *dns,
                                      const ss_crypto_t *crypto,
                                      ss_replay_filter_t *replay,
                                      const char *bind_addr,
                                      uint16_t bind_port,
                                      int timeout_sec,
                                      size_t max_conns) {
    if (loop == nullptr || dns == nullptr || crypto == nullptr) {
        return nullptr;
    }

    ss_tcp_server_t *srv = calloc(1, sizeof(*srv));
    if (srv == nullptr) {
        return nullptr;
    }
    srv->loop = loop;
    srv->dns = dns;
    srv->crypto = crypto;
    srv->replay = replay;
    srv->listen_fd = -1;
    srv->idle_timeout_ms = (timeout_sec > 0 ? (uint64_t)timeout_sec : 300ULL) * 1'000ULL;
    srv->max_conns = max_conns ? max_conns : 4'096;

    srv->listen_fd = bind_tcp_listener(bind_addr, bind_port, &srv->bound_port);
    if (srv->listen_fd < 0) {
        free(srv);
        return nullptr;
    }

    if (!ss_evloop_add(loop, srv->listen_fd, SS_EV_READ, tcp_on_accept, srv)) {
        close(srv->listen_fd);
        free(srv);
        return nullptr;
    }

    return srv;
}

void ss_tcp_server_destroy(ss_tcp_server_t *srv) {
    if (srv == nullptr) {
        return;
    }
    if (srv->listen_fd >= 0) {
        ss_evloop_del(srv->loop, srv->listen_fd);
        close(srv->listen_fd);
        srv->listen_fd = -1;
    }
    while (srv->conns_head != nullptr) {
        tcp_conn_close(srv->conns_head);
    }
    free(srv);
}

void ss_tcp_server_tick(ss_tcp_server_t *srv, uint64_t now_ms) {
    if (srv == nullptr) {
        return;
    }
    for (ss_tcp_conn_t *cur = srv->conns_head; cur != nullptr;) {
        ss_tcp_conn_t *next = cur->next;
        uint64_t limit = srv->idle_timeout_ms;
        if (cur->state == TCP_STATE_HANDSHAKE) {
            limit = SS_TCP_HANDSHAKE_TIMEOUT_MS;
        } else if (cur->state == TCP_STATE_RESOLVING || cur->state == TCP_STATE_CONNECTING) {
            limit = SS_TCP_CONNECT_TIMEOUT_MS;
        }
        if (now_ms >= cur->last_activity_ms && (now_ms - cur->last_activity_ms) >= limit) {
            LOG_D("TCP timeout %s -> %s",
                  cur->client_str,
                  cur->target_str[0] ? cur->target_str : "<handshake>");
            tcp_conn_close(cur);
        }
        cur = next;
    }
}

uint16_t ss_tcp_server_port(const ss_tcp_server_t *srv) {
    return (srv != nullptr) ? srv->bound_port : 0;
}

size_t ss_tcp_server_active_conns(const ss_tcp_server_t *srv) {
    return (srv != nullptr) ? srv->num_conns : 0;
}
