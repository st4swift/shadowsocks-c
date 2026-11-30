#include "local_tcp.h"
#include "addr.h"
#include "buffer.h"
#include "log.h"
#include "sysproxy.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

static constexpr uint64_t SS_LTCP_HANDSHAKE_TIMEOUT_MS = 15'000ULL;
static constexpr uint64_t SS_LTCP_CONNECT_TIMEOUT_MS   = 15'000ULL;
static constexpr size_t   SS_LTCP_IO_CHUNK             = 16'384;
static constexpr size_t   SS_LTCP_MAX_HTTP_HDR         = 16'384;

typedef enum : uint8_t {
    LTCP_PROTO_UNKNOWN = 0,
    LTCP_PROTO_SOCKS5,
    LTCP_PROTO_HTTP_CONNECT,
    LTCP_PROTO_HTTP_PLAIN,
} ltcp_proto_t;

typedef enum : uint8_t {
    LTCP_STATE_DETECT = 0,
    LTCP_STATE_SOCKS5_GREET,
    LTCP_STATE_SOCKS5_REQ,
    LTCP_STATE_SOCKS5_UDP_ASSOC,
    LTCP_STATE_HTTP_REQ,
    LTCP_STATE_STATIC_REPLY,
    LTCP_STATE_RESOLVING,
    LTCP_STATE_CONNECTING,
    LTCP_STATE_STREAMING,
} ltcp_state_t;

typedef struct ss_local_conn {
    ss_local_tcp_t *srv;
    ltcp_proto_t proto;
    ltcp_state_t state;

    int client_fd;
    int remote_fd;
    char client_str[64];
    char target_str[300];

    ss_client_stream_t stream;
    ss_buf_t c2r_raw;     /* Local client -> (handshake / plaintext before encrypt) */
    ss_buf_t c2r_cipher;  /* Encrypted bytes waiting to send to remote SS server */
    ss_buf_t r2c_cipher;  /* Encrypted bytes received from remote SS server */
    ss_buf_t r2c_plain;   /* Plaintext bytes waiting to send to local client */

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

    struct ss_local_conn *prev;
    struct ss_local_conn *next;
} ss_local_conn_t;

struct ss_local_tcp {
    ss_evloop_t *loop;
    ss_dns_t *dns;
    const ss_crypto_t *crypto;
    ss_replay_filter_t *replay;
    ss_local_udp_t *local_udp;

    char local_addr[256];
    int listen_fd;
    uint16_t bound_port;
    int http_listen_fd;
    uint16_t bound_http_port;

    char remote_host[256];
    uint16_t remote_port;
    bool remote_is_literal;
    struct sockaddr_storage remote_literal_sa;
    socklen_t remote_literal_len;

    uint64_t idle_timeout_ms;
    size_t max_conns;

    ss_local_conn_t *conns_head;
    size_t num_conns;
};

static void ltcp_on_client_ev(ss_evloop_t *loop, int fd, uint32_t events, void *udata);
static void ltcp_on_remote_ev(ss_evloop_t *loop, int fd, uint32_t events, void *udata);
static void ltcp_start_connect(ss_local_conn_t *conn);

static void set_tcp_nodelay(int fd) {
    int on = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
}

static void ltcp_conn_close(ss_local_conn_t *conn) {
    if (conn == nullptr) {
        return;
    }
    ss_local_tcp_t *srv = conn->srv;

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

    ss_client_stream_free(&conn->stream);
    ss_buf_free(&conn->c2r_raw);
    ss_buf_free(&conn->c2r_cipher);
    ss_buf_free(&conn->r2c_cipher);
    ss_buf_free(&conn->r2c_plain);
    free(conn);
}

static void ltcp_update_client_events(ss_local_conn_t *conn) {
    if (conn->client_fd < 0) {
        return;
    }
    uint32_t ev = SS_EV_NONE;
    if (conn->state != LTCP_STATE_STATIC_REPLY &&
        conn->state != LTCP_STATE_RESOLVING &&
        conn->state != LTCP_STATE_CONNECTING &&
        !conn->client_eof && !conn->client_read_paused) {
        ev |= SS_EV_READ;
    }
    if (ss_buf_len(&conn->r2c_plain) > 0 && !conn->client_wr_closed) {
        ev |= SS_EV_WRITE;
    }
    (void)ss_evloop_mod(conn->srv->loop, conn->client_fd, ev);
}

static void ltcp_update_remote_events(ss_local_conn_t *conn) {
    if (conn->remote_fd < 0) {
        return;
    }
    uint32_t ev = SS_EV_NONE;
    if (conn->state == LTCP_STATE_CONNECTING) {
        ev = SS_EV_WRITE;
    } else if (conn->state == LTCP_STATE_STREAMING) {
        if (!conn->remote_eof && !conn->remote_read_paused) {
            ev |= SS_EV_READ;
        }
        if (ss_buf_len(&conn->c2r_cipher) > 0 && !conn->remote_wr_closed) {
            ev |= SS_EV_WRITE;
        }
    }
    (void)ss_evloop_mod(conn->srv->loop, conn->remote_fd, ev);
}

static void ltcp_send_static_and_close(ss_local_conn_t *conn, const void *data, size_t len) {
    if (!ss_buf_append(&conn->r2c_plain, data, len)) {
        ltcp_conn_close(conn);
        return;
    }
    conn->state = LTCP_STATE_STATIC_REPLY;
    ltcp_update_client_events(conn);
}

static void ltcp_send_socks5_error(ss_local_conn_t *conn, uint8_t rep) {
    uint8_t pkt[10] = { 0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
    ltcp_send_static_and_close(conn, pkt, sizeof(pkt));
}

static void ltcp_send_http_error(ss_local_conn_t *conn, const char *status_line) {
    char resp[256] = {};
    int n = snprintf(resp, sizeof(resp),
                     "HTTP/1.1 %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                     status_line);
    if (n > 0) {
        ltcp_send_static_and_close(conn, resp, (size_t)n);
    } else {
        ltcp_conn_close(conn);
    }
}

static void ltcp_fail_upstream(ss_local_conn_t *conn) {
    if (conn->proto == LTCP_PROTO_SOCKS5) {
        ltcp_send_socks5_error(conn, 0x04); /* Host unreachable */
    } else {
        ltcp_send_http_error(conn, "502 Bad Gateway");
    }
}

/* Parse "host:port" or "[ipv6]:port" (or "host" with default_port) into ss_addr_t */
[[nodiscard]] static bool parse_host_port(const char *s, size_t len,
                                          uint16_t default_port,
                                          ss_addr_t *out) {
    if (s == nullptr || len == 0 || out == nullptr) {
        return false;
    }
    *out = (ss_addr_t){};

    char host[260] = {};
    uint16_t port = default_port;

    if (s[0] == '[') {
        /* Bracketed IPv6: [addr] or [addr]:port */
        const char *rb = memchr(s + 1, ']', len - 1);
        if (rb == nullptr) {
            return false;
        }
        size_t hlen = (size_t)(rb - (s + 1));
        if (hlen == 0 || hlen >= sizeof(host)) {
            return false;
        }
        memcpy(host, s + 1, hlen);
        host[hlen] = '\0';

        const char *after = rb + 1;
        size_t rem = len - (size_t)(after - s);
        if (rem > 0) {
            if (after[0] != ':' || rem < 2) {
                return false;
            }
            unsigned long p = 0;
            for (size_t i = 1; i < rem; i++) {
                if (!isdigit((unsigned char)after[i])) return false;
                p = p * 10 + (unsigned long)(after[i] - '0');
                if (p > 65535) return false;
            }
            if (p == 0) return false;
            port = (uint16_t)p;
        }
    } else {
        const char *colon = nullptr;
        size_t colon_count = 0;
        for (size_t i = 0; i < len; i++) {
            if (s[i] == ':') {
                colon = s + i;
                colon_count++;
            }
        }
        if (colon_count == 1) {
            size_t hlen = (size_t)(colon - s);
            if (hlen == 0 || hlen >= sizeof(host)) return false;
            memcpy(host, s, hlen);
            host[hlen] = '\0';

            size_t plen = len - hlen - 1;
            if (plen == 0) return false;
            unsigned long p = 0;
            for (size_t i = 0; i < plen; i++) {
                if (!isdigit((unsigned char)colon[1 + i])) return false;
                p = p * 10 + (unsigned long)(colon[1 + i] - '0');
                if (p > 65535) return false;
            }
            if (p == 0) return false;
            port = (uint16_t)p;
        } else {
            if (len >= sizeof(host)) return false;
            memcpy(host, s, len);
            host[len] = '\0';
        }
    }

    if (port == 0) {
        return false;
    }
    out->port = port;

    struct in_addr v4 = {};
    if (inet_pton(AF_INET, host, &v4) == 1) {
        out->atyp = SS_ATYP_IPV4;
        out->host.ipv4 = v4;
        return true;
    }

    struct in6_addr v6 = {};
    if (inet_pton(AF_INET6, host, &v6) == 1) {
        out->atyp = SS_ATYP_IPV6;
        out->host.ipv6 = v6;
        return true;
    }

    size_t dlen = strlen(host);
    if (dlen == 0 || dlen > 255) {
        return false;
    }
    out->atyp = SS_ATYP_DOMAIN;
    out->domain_len = (uint8_t)dlen;
    memcpy(out->host.domain, host, dlen + 1);
    return true;
}

static void ltcp_on_remote_connected(ss_local_conn_t *conn) {
    set_tcp_nodelay(conn->remote_fd);

    const uint8_t *init_ptr = ss_buf_len(&conn->c2r_raw) > 0
        ? ss_buf_read_ptr(&conn->c2r_raw) : nullptr;
    size_t init_len = ss_buf_len(&conn->c2r_raw);

    ss_crypto_err_t rc = ss_client_stream_encrypt_init(&conn->stream, &conn->target,
                                                       init_ptr, init_len,
                                                       &conn->c2r_cipher);
    if (rc != SS_CRYPTO_OK) {
        LOG_W("Local TCP encrypt_init failed for %s: %s", conn->target_str, ss_crypto_err_str(rc));
        ltcp_fail_upstream(conn);
        return;
    }
    if (init_len > 0) {
        ss_buf_consume(&conn->c2r_raw, init_len);
    }

    if (conn->proto == LTCP_PROTO_SOCKS5) {
        uint8_t ok_rep[10] = { 0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
        if (!ss_buf_append(&conn->r2c_plain, ok_rep, sizeof(ok_rep))) {
            ltcp_conn_close(conn);
            return;
        }
    } else if (conn->proto == LTCP_PROTO_HTTP_CONNECT) {
        static constexpr char kEstablished[] = "HTTP/1.1 200 Connection Established\r\n\r\n";
        if (!ss_buf_append(&conn->r2c_plain, kEstablished, sizeof(kEstablished) - 1)) {
            ltcp_conn_close(conn);
            return;
        }
    }

    conn->state = LTCP_STATE_STREAMING;
    conn->last_activity_ms = ss_now_ms();

    if (conn->client_eof && ss_buf_len(&conn->c2r_cipher) == 0 && !conn->remote_wr_closed) {
        (void)shutdown(conn->remote_fd, SHUT_WR);
        conn->remote_wr_closed = true;
    }

    ltcp_update_client_events(conn);
    ltcp_update_remote_events(conn);
}

static void ltcp_start_connect(ss_local_conn_t *conn) {
    while (conn->addr_idx < conn->naddrs) {
        const struct sockaddr_storage *sa = &conn->addrs[conn->addr_idx];
        socklen_t sa_len = conn->addr_lens[conn->addr_idx];
        conn->addr_idx++;

        int fd = socket(sa->ss_family, SOCK_STREAM, 0);
        if (fd < 0) {
            continue;
        }
        if (!ss_set_nonblock_cloexec(fd)) {
            close(fd);
            continue;
        }

        int rc = connect(fd, (const struct sockaddr *)sa, sa_len);
        if (rc == 0) {
            conn->remote_fd = fd;
            if (!ss_evloop_add(conn->srv->loop, fd, SS_EV_READ, ltcp_on_remote_ev, conn)) {
                close(fd);
                conn->remote_fd = -1;
                ltcp_fail_upstream(conn);
                return;
            }
            ltcp_on_remote_connected(conn);
            return;
        }

        if (errno == EINPROGRESS) {
            conn->remote_fd = fd;
            conn->state = LTCP_STATE_CONNECTING;
            conn->last_activity_ms = ss_now_ms();
            if (!ss_evloop_add(conn->srv->loop, fd, SS_EV_WRITE, ltcp_on_remote_ev, conn)) {
                close(fd);
                conn->remote_fd = -1;
                ltcp_fail_upstream(conn);
                return;
            }
            ltcp_update_client_events(conn);
            return;
        }

        close(fd);
    }

    LOG_W("Local TCP: failed to connect to SS server %s:%u for target %s",
          conn->srv->remote_host, (unsigned)conn->srv->remote_port, conn->target_str);
    ltcp_fail_upstream(conn);
}

static void ltcp_on_dns(int status,
                        const struct sockaddr_storage *addrs,
                        const socklen_t *addr_lens,
                        size_t naddrs,
                        void *udata) {
    ss_local_conn_t *conn = udata;
    conn->dns_req = nullptr;

    if (status != 0 || naddrs == 0) {
        LOG_W("Local TCP: DNS lookup failed for SS server '%s': %s",
              conn->srv->remote_host, gai_strerror(status));
        ltcp_fail_upstream(conn);
        return;
    }

    size_t count = naddrs > SS_DNS_MAX_ADDRS ? SS_DNS_MAX_ADDRS : naddrs;
    memcpy(conn->addrs, addrs, count * sizeof(addrs[0]));
    memcpy(conn->addr_lens, addr_lens, count * sizeof(addr_lens[0]));
    conn->naddrs = count;
    conn->addr_idx = 0;
    ltcp_start_connect(conn);
}

static void ltcp_begin_upstream(ss_local_conn_t *conn) {
    ss_addr_format(&conn->target, conn->target_str, sizeof(conn->target_str));
    LOG_D("Local TCP %s -> %s", conn->client_str, conn->target_str);

    if (conn->srv->remote_is_literal) {
        conn->addrs[0] = conn->srv->remote_literal_sa;
        conn->addr_lens[0] = conn->srv->remote_literal_len;
        conn->naddrs = 1;
        conn->addr_idx = 0;
        ltcp_start_connect(conn);
        return;
    }

    conn->state = LTCP_STATE_RESOLVING;
    conn->last_activity_ms = ss_now_ms();
    ltcp_update_client_events(conn);

    conn->dns_req = ss_dns_resolve(conn->srv->dns,
                                   conn->srv->remote_host,
                                   conn->srv->remote_port,
                                   SOCK_STREAM,
                                   ltcp_on_dns,
                                   conn);
    if (conn->dns_req == nullptr) {
        ltcp_fail_upstream(conn);
    }
}

static void ltcp_handle_udp_associate(ss_local_conn_t *conn) {
    if (conn->srv->local_udp == nullptr) {
        ltcp_send_socks5_error(conn, 0x07); /* Command not supported */
        return;
    }

    struct sockaddr_storage udp_sa = {};
    socklen_t udp_sa_len = 0;
    if (!ss_local_udp_bound_addr(conn->srv->local_udp, &udp_sa, &udp_sa_len)) {
        ltcp_send_socks5_error(conn, 0x01);
        return;
    }
    uint16_t udp_port = ss_local_udp_port(conn->srv->local_udp);

    /* If UDP is bound to 0.0.0.0 or ::, reply with the local IP of this TCP connection */
    struct sockaddr_storage reply_sa = udp_sa;
    bool is_wild = false;
    if (udp_sa.ss_family == AF_INET) {
        is_wild = (((struct sockaddr_in *)&udp_sa)->sin_addr.s_addr == htonl(INADDR_ANY));
    } else if (udp_sa.ss_family == AF_INET6) {
        is_wild = IN6_IS_ADDR_UNSPECIFIED(&((struct sockaddr_in6 *)&udp_sa)->sin6_addr);
    }

    if (is_wild) {
        struct sockaddr_storage local_tcp_sa = {};
        socklen_t l_len = sizeof(local_tcp_sa);
        if (getsockname(conn->client_fd, (struct sockaddr *)&local_tcp_sa, &l_len) == 0) {
            reply_sa = local_tcp_sa;
        }
    }

    uint8_t rep[32] = {};
    size_t rep_len = 0;
    rep[0] = 0x05;
    rep[1] = 0x00;
    rep[2] = 0x00;

    if (reply_sa.ss_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)&reply_sa;
        rep[3] = 0x01;
        memcpy(rep + 4, &sin->sin_addr, 4);
        rep[8] = (uint8_t)((udp_port >> 8) & 0xFFU);
        rep[9] = (uint8_t)(udp_port & 0xFFU);
        rep_len = 10;
    } else if (reply_sa.ss_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)&reply_sa;
        if (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr)) {
            rep[3] = 0x01;
            memcpy(rep + 4, sin6->sin6_addr.s6_addr + 12, 4);
            rep[8] = (uint8_t)((udp_port >> 8) & 0xFFU);
            rep[9] = (uint8_t)(udp_port & 0xFFU);
            rep_len = 10;
        } else {
            rep[3] = 0x04;
            memcpy(rep + 4, &sin6->sin6_addr, 16);
            rep[20] = (uint8_t)((udp_port >> 8) & 0xFFU);
            rep[21] = (uint8_t)(udp_port & 0xFFU);
            rep_len = 22;
        }
    } else {
        ltcp_send_socks5_error(conn, 0x01);
        return;
    }

    if (!ss_buf_append(&conn->r2c_plain, rep, rep_len)) {
        ltcp_conn_close(conn);
        return;
    }
    conn->state = LTCP_STATE_SOCKS5_UDP_ASSOC;
    conn->last_activity_ms = ss_now_ms();
    ltcp_update_client_events(conn);
}

static void ltcp_serve_pac(ss_local_conn_t *conn) {
    char host[256] = {};
    char url_host[264] = {};
    ss_sysproxy_normalize_host(conn->srv->local_addr, host, sizeof(host));
    if (strchr(host, ':') != nullptr) {
        snprintf(url_host, sizeof(url_host), "[%s]", host);
    } else {
        snprintf(url_host, sizeof(url_host), "%s", host);
    }

    uint16_t socks_port = conn->srv->bound_port;
    uint16_t http_port = conn->srv->bound_http_port != 0
        ? conn->srv->bound_http_port : socks_port;

    char pac_body[1024] = {};
    int body_len = snprintf(
        pac_body, sizeof(pac_body),
        "function FindProxyForURL(url, host) {\n"
        "  if (isPlainHostName(host) ||\n"
        "      shExpMatch(host, \"*.local\") ||\n"
        "      isInNet(host, \"127.0.0.0\", \"255.0.0.0\") ||\n"
        "      isInNet(host, \"10.0.0.0\", \"255.0.0.0\") ||\n"
        "      isInNet(host, \"172.16.0.0\", \"255.240.0.0\") ||\n"
        "      isInNet(host, \"192.168.0.0\", \"255.255.0.0\")) {\n"
        "    return \"DIRECT\";\n"
        "  }\n"
        "  return \"SOCKS5 %s:%u; PROXY %s:%u; DIRECT\";\n"
        "}\n",
        url_host, (unsigned)socks_port, url_host, (unsigned)http_port);

    if (body_len <= 0 || (size_t)body_len >= sizeof(pac_body)) {
        ltcp_send_http_error(conn, "500 Internal Server Error");
        return;
    }

    char resp[1536] = {};
    int n = snprintf(
        resp, sizeof(resp),
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: application/x-ns-proxy-autoconfig\r\n"
        "Content-Length: %d\r\n"
        "Cache-Control: no-cache\r\n"
        "Connection: close\r\n"
        "\r\n"
        "%s",
        body_len, pac_body);

    if (n > 0 && (size_t)n < sizeof(resp)) {
        ltcp_send_static_and_close(conn, resp, (size_t)n);
    } else {
        ltcp_conn_close(conn);
    }
}

static bool ltcp_process_http_request(ss_local_conn_t *conn) {
    size_t avail = ss_buf_len(&conn->c2r_raw);
    const char *buf = (const char *)ss_buf_read_ptr(&conn->c2r_raw);

    const char *hdr_end = nullptr;
    for (size_t i = 0; i + 3 < avail; i++) {
        if (buf[i] == '\r' && buf[i + 1] == '\n' &&
            buf[i + 2] == '\r' && buf[i + 3] == '\n') {
            hdr_end = buf + i;
            break;
        }
    }
    if (hdr_end == nullptr) {
        if (avail >= SS_LTCP_MAX_HTTP_HDR) {
            ltcp_send_http_error(conn, "431 Request Header Fields Too Large");
            return false;
        }
        return true; /* Wait for more header bytes */
    }

    size_t hdr_total_len = (size_t)((hdr_end + 4) - buf);

    /* Parse request line: METHOD SP REQUEST-TARGET SP HTTP/x.y CRLF */
    const char *line_end = nullptr;
    for (const char *p = buf; p + 1 <= hdr_end + 1; p++) {
        if (p[0] == '\r' && p[1] == '\n') {
            line_end = p;
            break;
        }
    }
    if (line_end == nullptr) {
        ltcp_send_http_error(conn, "400 Bad Request");
        return false;
    }

    const char *sp1 = memchr(buf, ' ', (size_t)(line_end - buf));
    if (sp1 == nullptr) {
        ltcp_send_http_error(conn, "400 Bad Request");
        return false;
    }
    const char *sp2 = memchr(sp1 + 1, ' ', (size_t)(line_end - (sp1 + 1)));
    if (sp2 == nullptr) {
        ltcp_send_http_error(conn, "400 Bad Request");
        return false;
    }

    size_t method_len = (size_t)(sp1 - buf);
    const char *uri = sp1 + 1;
    size_t uri_len = (size_t)(sp2 - uri);
    const char *version = sp2 + 1;
    size_t version_len = (size_t)(line_end - version);

    /* Built-in PAC file for NetworkManager / browser autoconfig */
    if (method_len == 3 && strncasecmp(buf, "GET", 3) == 0 &&
        ((uri_len == 10 && memcmp(uri, "/proxy.pac", 10) == 0) ||
         (uri_len == 9 && memcmp(uri, "/wpad.dat", 9) == 0))) {
        ss_buf_consume(&conn->c2r_raw, hdr_total_len);
        ltcp_serve_pac(conn);
        return false;
    }

    /* HTTPS CONNECT tunnel */
    if (method_len == 7 && strncasecmp(buf, "CONNECT", 7) == 0) {
        if (!parse_host_port(uri, uri_len, 443, &conn->target)) {
            ltcp_send_http_error(conn, "400 Bad Request");
            return false;
        }
        conn->proto = LTCP_PROTO_HTTP_CONNECT;
        /* Consume CONNECT headers; any pipelined TLS ClientHello remains in c2r_raw */
        ss_buf_consume(&conn->c2r_raw, hdr_total_len);
        ltcp_begin_upstream(conn);
        return false;
    }

    /* Plain HTTP proxy: absolute-form http://host[:port]/path */
    if (uri_len < 8 || strncasecmp(uri, "http://", 7) != 0) {
        ltcp_send_http_error(conn, "400 Bad Request");
        return false;
    }

    const char *auth_start = uri + 7;
    size_t rest_len = uri_len - 7;
    const char *path_start = memchr(auth_start, '/', rest_len);
    size_t auth_len = path_start != nullptr ? (size_t)(path_start - auth_start) : rest_len;

    if (!parse_host_port(auth_start, auth_len, 80, &conn->target)) {
        ltcp_send_http_error(conn, "400 Bad Request");
        return false;
    }

    const char *origin_path = path_start != nullptr ? path_start : "/";
    size_t origin_path_len = path_start != nullptr
        ? (size_t)((uri + uri_len) - path_start) : 1;

    /* Rewrite request into temporary buffer: origin-form + clean hop-by-hop headers + remaining body */
    ss_buf_t rewritten = {};
    if (!ss_buf_init(&rewritten, avail + 64)) {
        ltcp_conn_close(conn);
        return false;
    }

    bool ok = ss_buf_append(&rewritten, buf, method_len) &&
              ss_buf_append(&rewritten, " ", 1) &&
              ss_buf_append(&rewritten, origin_path, origin_path_len) &&
              ss_buf_append(&rewritten, " ", 1) &&
              ss_buf_append(&rewritten, version, version_len) &&
              ss_buf_append(&rewritten, "\r\n", 2);

    const char *p = line_end + 2;
    while (ok && p < hdr_end) {
        const char *next_crlf = nullptr;
        for (const char *q = p; q + 1 <= hdr_end + 1; q++) {
            if (q[0] == '\r' && q[1] == '\n') {
                next_crlf = q;
                break;
            }
        }
        if (next_crlf == nullptr) {
            break;
        }
        size_t hline_len = (size_t)(next_crlf - p);
        bool skip = (hline_len >= 17 && strncasecmp(p, "Proxy-Connection:", 17) == 0) ||
                    (hline_len >= 20 && strncasecmp(p, "Proxy-Authorization:", 20) == 0) ||
                    (hline_len >= 11 && strncasecmp(p, "Connection:", 11) == 0);
        if (!skip && hline_len > 0) {
            ok = ss_buf_append(&rewritten, p, hline_len) &&
                 ss_buf_append(&rewritten, "\r\n", 2);
        }
        p = next_crlf + 2;
    }

    static constexpr char kConnClose[] = "Connection: close\r\n\r\n";
    ok = ok && ss_buf_append(&rewritten, kConnClose, sizeof(kConnClose) - 1);

    size_t body_len = avail - hdr_total_len;
    if (ok && body_len > 0) {
        ok = ss_buf_append(&rewritten, buf + hdr_total_len, body_len);
    }

    if (!ok) {
        ss_buf_free(&rewritten);
        ltcp_conn_close(conn);
        return false;
    }

    ss_buf_free(&conn->c2r_raw);
    conn->c2r_raw = rewritten;
    conn->proto = LTCP_PROTO_HTTP_PLAIN;
    ltcp_begin_upstream(conn);
    return false;
}

static bool ltcp_process_client_handshake(ss_local_conn_t *conn) {
    for (;;) {
        size_t avail = ss_buf_len(&conn->c2r_raw);
        if (avail == 0) {
            return true;
        }
        const uint8_t *src = ss_buf_read_ptr(&conn->c2r_raw);

        switch (conn->state) {
        case LTCP_STATE_DETECT:
            if (src[0] == 0x05) {
                conn->proto = LTCP_PROTO_SOCKS5;
                conn->state = LTCP_STATE_SOCKS5_GREET;
            } else if (src[0] >= 'A' && src[0] <= 'Z') {
                conn->state = LTCP_STATE_HTTP_REQ;
            } else {
                LOG_D("Local TCP %s: unrecognized initial byte 0x%02x", conn->client_str, src[0]);
                ltcp_conn_close(conn);
                return false;
            }
            break;

        case LTCP_STATE_SOCKS5_GREET: {
            if (avail < 2) {
                return true;
            }
            if (src[0] != 0x05) {
                ltcp_conn_close(conn);
                return false;
            }
            size_t nmethods = src[1];
            if (avail < 2 + nmethods) {
                return true;
            }
            bool has_no_auth = false;
            for (size_t i = 0; i < nmethods; i++) {
                if (src[2 + i] == 0x00) {
                    has_no_auth = true;
                    break;
                }
            }
            ss_buf_consume(&conn->c2r_raw, 2 + nmethods);
            if (!has_no_auth) {
                uint8_t reject[2] = { 0x05, 0xFF };
                ltcp_send_static_and_close(conn, reject, sizeof(reject));
                return false;
            }
            uint8_t accept[2] = { 0x05, 0x00 };
            if (!ss_buf_append(&conn->r2c_plain, accept, sizeof(accept))) {
                ltcp_conn_close(conn);
                return false;
            }
            conn->state = LTCP_STATE_SOCKS5_REQ;
            ltcp_update_client_events(conn);
            break;
        }

        case LTCP_STATE_SOCKS5_REQ: {
            if (avail < 4) {
                return true;
            }
            if (src[0] != 0x05 || src[2] != 0x00) {
                ltcp_send_socks5_error(conn, 0x01);
                return false;
            }
            uint8_t cmd = src[1];
            if (cmd == 0x03) { /* UDP ASSOCIATE allows DST.ADDR=0.0.0.0/:: and DST.PORT=0 */
                uint8_t atyp = src[3];
                size_t addr_len = 0;
                if (atyp == SS_ATYP_IPV4) {
                    addr_len = 1 + 4 + 2;
                } else if (atyp == SS_ATYP_IPV6) {
                    addr_len = 1 + 16 + 2;
                } else if (atyp == SS_ATYP_DOMAIN) {
                    if (avail < 5) return true;
                    addr_len = 1 + 1 + (size_t)src[4] + 2;
                } else {
                    ltcp_send_socks5_error(conn, 0x08);
                    return false;
                }
                if (avail < 3 + addr_len) {
                    return true;
                }
                ss_buf_consume(&conn->c2r_raw, 3 + addr_len);
                ltcp_handle_udp_associate(conn);
                return false;
            }

            ss_addr_t target = {};
            size_t consumed = 0;
            ss_addr_status_t st = ss_addr_parse(src + 3, avail - 3, &target, &consumed);
            if (st == SS_ADDR_INCOMPLETE) {
                return true;
            }
            if (st != SS_ADDR_OK) {
                ltcp_send_socks5_error(conn, 0x08); /* Address type not supported */
                return false;
            }

            ss_buf_consume(&conn->c2r_raw, 3 + consumed);
            if (cmd == 0x01) { /* CONNECT */
                conn->target = target;
                ltcp_begin_upstream(conn);
                return false;
            }
            ltcp_send_socks5_error(conn, 0x07); /* Command not supported */
            return false;
        }

        case LTCP_STATE_HTTP_REQ:
            return ltcp_process_http_request(conn);

        default:
            return true;
        }
    }
}

static void ltcp_on_client_ev([[maybe_unused]] ss_evloop_t *loop,
                              int fd,
                              uint32_t events,
                              void *udata) {
    ss_local_conn_t *conn = udata;

    if ((events & SS_EV_ERR) != 0 && (events & (SS_EV_READ | SS_EV_WRITE)) == 0) {
        ltcp_conn_close(conn);
        return;
    }

    /* Flush plaintext replies to local client */
    if ((events & SS_EV_WRITE) != 0 && ss_buf_len(&conn->r2c_plain) > 0) {
        while (ss_buf_len(&conn->r2c_plain) > 0) {
            ssize_t n = send(fd, ss_buf_read_ptr(&conn->r2c_plain),
                             ss_buf_len(&conn->r2c_plain), 0);
            if (n > 0) {
                ss_buf_consume(&conn->r2c_plain, (size_t)n);
                conn->last_activity_ms = ss_now_ms();
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                break;
            } else {
                ltcp_conn_close(conn);
                return;
            }
        }

        if (conn->state == LTCP_STATE_STATIC_REPLY && ss_buf_len(&conn->r2c_plain) == 0) {
            ltcp_conn_close(conn);
            return;
        }

        if (conn->remote_read_paused && ss_buf_len(&conn->r2c_plain) < SS_BUF_LOW_WATER) {
            conn->remote_read_paused = false;
            ltcp_update_remote_events(conn);
        }

        if (conn->state == LTCP_STATE_STREAMING &&
            conn->remote_eof && ss_buf_len(&conn->r2c_plain) == 0 && !conn->client_wr_closed) {
            (void)shutdown(fd, SHUT_WR);
            conn->client_wr_closed = true;
            if (conn->client_eof) {
                ltcp_conn_close(conn);
                return;
            }
        }
        ltcp_update_client_events(conn);
    }

    /* Read from local client */
    if ((events & (SS_EV_READ | SS_EV_ERR)) != 0 &&
        conn->state != LTCP_STATE_STATIC_REPLY &&
        conn->state != LTCP_STATE_RESOLVING &&
        conn->state != LTCP_STATE_CONNECTING) {
        uint8_t tmp[SS_LTCP_IO_CHUNK];
        for (;;) {
            ssize_t n = recv(fd, tmp, sizeof(tmp), 0);
            if (n > 0) {
                conn->last_activity_ms = ss_now_ms();
                if (conn->state == LTCP_STATE_SOCKS5_UDP_ASSOC) {
                    /* Discard any stray bytes on UDP ASSOCIATE control TCP channel */
                    continue;
                }
                if (conn->state == LTCP_STATE_STREAMING) {
                    ss_crypto_err_t rc = ss_client_stream_encrypt(&conn->stream, tmp, (size_t)n,
                                                                  &conn->c2r_cipher);
                    if (rc != SS_CRYPTO_OK) {
                        ltcp_conn_close(conn);
                        return;
                    }
                    if (ss_buf_len(&conn->c2r_cipher) >= SS_BUF_HIGH_WATER) {
                        conn->client_read_paused = true;
                        break;
                    }
                } else {
                    if (!ss_buf_append(&conn->c2r_raw, tmp, (size_t)n)) {
                        ltcp_conn_close(conn);
                        return;
                    }
                    if (!ltcp_process_client_handshake(conn)) {
                        return;
                    }
                    if (conn->state != LTCP_STATE_DETECT &&
                        conn->state != LTCP_STATE_SOCKS5_GREET &&
                        conn->state != LTCP_STATE_SOCKS5_REQ &&
                        conn->state != LTCP_STATE_HTTP_REQ) {
                        break;
                    }
                }
            } else if (n == 0) {
                conn->client_eof = true;
                if (conn->state != LTCP_STATE_STREAMING) {
                    ltcp_conn_close(conn);
                    return;
                }
                if (ss_buf_len(&conn->c2r_cipher) == 0 && !conn->remote_wr_closed && conn->remote_fd >= 0) {
                    (void)shutdown(conn->remote_fd, SHUT_WR);
                    conn->remote_wr_closed = true;
                    if (conn->remote_eof && ss_buf_len(&conn->r2c_plain) == 0) {
                        ltcp_conn_close(conn);
                        return;
                    }
                }
                break;
            } else if (errno == EINTR) {
                continue;
            } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            } else {
                ltcp_conn_close(conn);
                return;
            }
        }

        ltcp_update_client_events(conn);
        if (conn->state == LTCP_STATE_STREAMING) {
            ltcp_update_remote_events(conn);
        }
    }
}

static void ltcp_on_remote_ev([[maybe_unused]] ss_evloop_t *loop,
                              int fd,
                              uint32_t events,
                              void *udata) {
    ss_local_conn_t *conn = udata;

    if (conn->state == LTCP_STATE_CONNECTING) {
        int so_err = 0;
        socklen_t slen = sizeof(so_err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) < 0 || so_err != 0) {
            ss_evloop_del(conn->srv->loop, fd);
            close(fd);
            conn->remote_fd = -1;
            ltcp_start_connect(conn);
            return;
        }
        ltcp_on_remote_connected(conn);
        return;
    }

    if ((events & SS_EV_ERR) != 0 && (events & (SS_EV_READ | SS_EV_WRITE)) == 0) {
        ltcp_conn_close(conn);
        return;
    }

    /* Flush ciphertext to remote Shadowsocks server */
    if ((events & SS_EV_WRITE) != 0 && ss_buf_len(&conn->c2r_cipher) > 0) {
        while (ss_buf_len(&conn->c2r_cipher) > 0) {
            ssize_t n = send(fd, ss_buf_read_ptr(&conn->c2r_cipher),
                             ss_buf_len(&conn->c2r_cipher), 0);
            if (n > 0) {
                ss_buf_consume(&conn->c2r_cipher, (size_t)n);
                conn->last_activity_ms = ss_now_ms();
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                break;
            } else {
                ltcp_conn_close(conn);
                return;
            }
        }

        if (conn->client_read_paused && ss_buf_len(&conn->c2r_cipher) < SS_BUF_LOW_WATER) {
            conn->client_read_paused = false;
            ltcp_update_client_events(conn);
        }

        if (conn->client_eof && ss_buf_len(&conn->c2r_cipher) == 0 && !conn->remote_wr_closed) {
            (void)shutdown(fd, SHUT_WR);
            conn->remote_wr_closed = true;
            if (conn->remote_eof && ss_buf_len(&conn->r2c_plain) == 0) {
                ltcp_conn_close(conn);
                return;
            }
        }
        ltcp_update_remote_events(conn);
    }

    /* Read encrypted response from remote Shadowsocks server */
    if ((events & (SS_EV_READ | SS_EV_ERR)) != 0) {
        for (;;) {
            if (!ss_buf_reserve(&conn->r2c_cipher, SS_LTCP_IO_CHUNK)) {
                ltcp_conn_close(conn);
                return;
            }
            ssize_t n = recv(fd, ss_buf_write_ptr(&conn->r2c_cipher), SS_LTCP_IO_CHUNK, 0);
            if (n > 0) {
                ss_buf_commit(&conn->r2c_cipher, (size_t)n);
                conn->last_activity_ms = ss_now_ms();

                ss_crypto_err_t rc = ss_client_stream_decrypt(&conn->stream,
                                                              &conn->r2c_cipher,
                                                              &conn->r2c_plain,
                                                              conn->srv->replay);
                if (rc != SS_CRYPTO_OK) {
                    LOG_W("Local TCP decrypt error for %s: %s",
                          conn->target_str, ss_crypto_err_str(rc));
                    ltcp_conn_close(conn);
                    return;
                }
                if (ss_buf_len(&conn->r2c_plain) >= SS_BUF_HIGH_WATER) {
                    conn->remote_read_paused = true;
                    break;
                }
            } else if (n == 0) {
                conn->remote_eof = true;
                if (ss_buf_len(&conn->r2c_plain) == 0 && !conn->client_wr_closed) {
                    (void)shutdown(conn->client_fd, SHUT_WR);
                    conn->client_wr_closed = true;
                    if (conn->client_eof) {
                        ltcp_conn_close(conn);
                        return;
                    }
                }
                break;
            } else if (errno == EINTR) {
                continue;
            } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            } else {
                ltcp_conn_close(conn);
                return;
            }
        }

        ltcp_update_remote_events(conn);
        ltcp_update_client_events(conn);
    }
}

static void ltcp_on_accept([[maybe_unused]] ss_evloop_t *loop,
                           int listen_fd,
                           uint32_t events,
                           void *udata) {
    ss_local_tcp_t *srv = udata;
    if ((events & SS_EV_READ) == 0) {
        return;
    }

    for (;;) {
        struct sockaddr_storage sa = {};
        socklen_t sa_len = sizeof(sa);
        int cfd = accept(listen_fd, (struct sockaddr *)&sa, &sa_len);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            LOG_W("Local TCP accept error: %s", strerror(errno));
            break;
        }

        if (srv->num_conns >= srv->max_conns) {
            close(cfd);
            continue;
        }
        if (!ss_set_nonblock_cloexec(cfd)) {
            close(cfd);
            continue;
        }
        set_tcp_nodelay(cfd);

        ss_local_conn_t *conn = calloc(1, sizeof(ss_local_conn_t));
        if (conn == nullptr) {
            close(cfd);
            continue;
        }
        conn->srv = srv;
        conn->state = LTCP_STATE_DETECT;
        conn->client_fd = cfd;
        conn->remote_fd = -1;
        conn->last_activity_ms = ss_now_ms();
        ss_sockaddr_format((const struct sockaddr *)&sa, conn->client_str, sizeof(conn->client_str));

        if (!ss_client_stream_init(&conn->stream, srv->crypto) ||
            !ss_buf_init(&conn->c2r_raw, 4096) ||
            !ss_buf_init(&conn->c2r_cipher, 8192) ||
            !ss_buf_init(&conn->r2c_cipher, 8192) ||
            !ss_buf_init(&conn->r2c_plain, 8192)) {
            ss_client_stream_free(&conn->stream);
            ss_buf_free(&conn->c2r_raw);
            ss_buf_free(&conn->c2r_cipher);
            ss_buf_free(&conn->r2c_cipher);
            ss_buf_free(&conn->r2c_plain);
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

        if (!ss_evloop_add(srv->loop, cfd, SS_EV_READ, ltcp_on_client_ev, conn)) {
            ltcp_conn_close(conn);
        }
    }
}

[[nodiscard]] static bool parse_remote_literal(const char *host, uint16_t port,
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

[[nodiscard]] static int bind_local_tcp(const char *bind_addr, uint16_t port, uint16_t *bound_port) {
    const char *addr_try = (bind_addr != nullptr && bind_addr[0] != '\0') ? bind_addr : "127.0.0.1";
    char port_str[16] = {};
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);

    struct addrinfo hints = {
        .ai_family = AF_UNSPEC,
        .ai_socktype = SOCK_STREAM,
        .ai_flags = AI_PASSIVE,
    };
    struct addrinfo *res = nullptr;
    int gai = getaddrinfo(addr_try, port_str, &hints, &res);
    if (gai != 0) {
        LOG_E("Local TCP getaddrinfo(%s:%u): %s", addr_try, (unsigned)port, gai_strerror(gai));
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

        if (bind(fd, ai->ai_addr, ai->ai_addrlen) == 0 && listen(fd, 128) == 0) {
            struct sockaddr_storage ss = {};
            socklen_t slen = sizeof(ss);
            if (getsockname(fd, (struct sockaddr *)&ss, &slen) == 0) {
                if (ss.ss_family == AF_INET) {
                    *bound_port = ntohs(((struct sockaddr_in *)&ss)->sin_port);
                } else if (ss.ss_family == AF_INET6) {
                    *bound_port = ntohs(((struct sockaddr_in6 *)&ss)->sin6_port);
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

ss_local_tcp_t *ss_local_tcp_create(ss_evloop_t *loop,
                                    ss_dns_t *dns,
                                    const ss_crypto_t *crypto,
                                    ss_replay_filter_t *replay,
                                    ss_local_udp_t *local_udp,
                                    const char *local_addr,
                                    uint16_t local_port,
                                    uint16_t http_port,
                                    const char *remote_host,
                                    uint16_t remote_port,
                                    int timeout_sec,
                                    size_t max_conns) {
    if (loop == nullptr || crypto == nullptr || remote_host == nullptr || remote_host[0] == '\0') {
        return nullptr;
    }

    ss_local_tcp_t *srv = calloc(1, sizeof(ss_local_tcp_t));
    if (srv == nullptr) {
        return nullptr;
    }

    srv->loop = loop;
    srv->dns = dns;
    srv->crypto = crypto;
    srv->replay = replay;
    srv->local_udp = local_udp;
    srv->listen_fd = -1;
    srv->http_listen_fd = -1;
    snprintf(srv->local_addr, sizeof(srv->local_addr), "%s",
             (local_addr != nullptr && local_addr[0] != '\0') ? local_addr : "127.0.0.1");
    snprintf(srv->remote_host, sizeof(srv->remote_host), "%s", remote_host);
    srv->remote_port = remote_port;
    srv->idle_timeout_ms = (uint64_t)(timeout_sec > 0 ? timeout_sec : 300) * 1'000ULL;
    srv->max_conns = (max_conns > 0) ? max_conns : 4'096;

    if (parse_remote_literal(remote_host, remote_port,
                             &srv->remote_literal_sa, &srv->remote_literal_len)) {
        srv->remote_is_literal = true;
    }

    srv->listen_fd = bind_local_tcp(srv->local_addr, local_port, &srv->bound_port);
    if (srv->listen_fd < 0 || !ss_set_nonblock_cloexec(srv->listen_fd) ||
        !ss_evloop_add(loop, srv->listen_fd, SS_EV_READ, ltcp_on_accept, srv)) {
        LOG_E("Failed to listen on local TCP %s:%u", srv->local_addr, (unsigned)local_port);
        ss_local_tcp_destroy(srv);
        return nullptr;
    }

    if (http_port > 0 && http_port != srv->bound_port) {
        srv->http_listen_fd = bind_local_tcp(srv->local_addr, http_port, &srv->bound_http_port);
        if (srv->http_listen_fd < 0 || !ss_set_nonblock_cloexec(srv->http_listen_fd) ||
            !ss_evloop_add(loop, srv->http_listen_fd, SS_EV_READ, ltcp_on_accept, srv)) {
            LOG_E("Failed to listen on local HTTP proxy %s:%u", srv->local_addr, (unsigned)http_port);
            ss_local_tcp_destroy(srv);
            return nullptr;
        }
    }

    return srv;
}

void ss_local_tcp_destroy(ss_local_tcp_t *srv) {
    if (srv == nullptr) {
        return;
    }
    while (srv->conns_head != nullptr) {
        ltcp_conn_close(srv->conns_head);
    }
    if (srv->listen_fd >= 0) {
        ss_evloop_del(srv->loop, srv->listen_fd);
        close(srv->listen_fd);
        srv->listen_fd = -1;
    }
    if (srv->http_listen_fd >= 0) {
        ss_evloop_del(srv->loop, srv->http_listen_fd);
        close(srv->http_listen_fd);
        srv->http_listen_fd = -1;
    }
    free(srv);
}

void ss_local_tcp_tick(ss_local_tcp_t *srv, uint64_t now_ms) {
    if (srv == nullptr) {
        return;
    }
    ss_local_conn_t *conn = srv->conns_head;
    while (conn != nullptr) {
        ss_local_conn_t *next = conn->next;
        uint64_t limit = srv->idle_timeout_ms;
        if (conn->state == LTCP_STATE_DETECT ||
            conn->state == LTCP_STATE_SOCKS5_GREET ||
            conn->state == LTCP_STATE_SOCKS5_REQ ||
            conn->state == LTCP_STATE_HTTP_REQ ||
            conn->state == LTCP_STATE_STATIC_REPLY) {
            limit = SS_LTCP_HANDSHAKE_TIMEOUT_MS;
        } else if (conn->state == LTCP_STATE_RESOLVING ||
                   conn->state == LTCP_STATE_CONNECTING) {
            limit = SS_LTCP_CONNECT_TIMEOUT_MS;
        }

        if (now_ms >= conn->last_activity_ms && (now_ms - conn->last_activity_ms) >= limit) {
            ltcp_conn_close(conn);
        }
        conn = next;
    }
}

uint16_t ss_local_tcp_port(const ss_local_tcp_t *srv) {
    return (srv != nullptr) ? srv->bound_port : 0;
}

uint16_t ss_local_tcp_http_port(const ss_local_tcp_t *srv) {
    if (srv == nullptr) return 0;
    return srv->bound_http_port != 0 ? srv->bound_http_port : srv->bound_port;
}
