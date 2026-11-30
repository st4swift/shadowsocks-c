#include "addr.h"
#include "base64.h"
#include "blake3.h"
#include "buffer.h"
#include "crypto.h"
#include "dns.h"
#include "evloop.h"
#include "local_tcp.h"
#include "local_udp.h"
#include "log.h"
#include "replay.h"
#include "tcp_relay.h"
#include "udp_relay.h"
#include "xchacha20.h"

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <netinet/in.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static void write_u16be_e(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8) & 0xFFU);
    p[1] = (uint8_t)(v & 0xFFU);
}

static void write_u64be_e(uint8_t *p, uint64_t v) {
    for (int i = 7; i >= 0; i--) {
        p[i] = (uint8_t)(v & 0xFFU);
        v >>= 8;
    }
}

static uint16_t read_u16be_e(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint64_t read_u64be_e(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}

static void inc_nonce_le_e(uint8_t nonce[static 12]) {
    uint16_t c = 1;
    for (int i = 0; i < 12; i++) {
        c += nonce[i];
        nonce[i] = (uint8_t)(c & 0xFFU);
        c >>= 8;
    }
}

static void ref_seal(const EVP_CIPHER *evp, const uint8_t *key, const uint8_t nonce[static 12],
                     const uint8_t *pt, size_t len, uint8_t *ct, uint8_t tag[static 16]) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int outl = 0, finl = 0;
    assert(ctx != nullptr);
    assert(EVP_EncryptInit_ex(ctx, evp, nullptr, nullptr, nullptr) == 1);
    assert(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr) == 1);
    assert(EVP_EncryptInit_ex(ctx, nullptr, nullptr, key, nonce) == 1);
    if (len > 0) assert(EVP_EncryptUpdate(ctx, ct, &outl, pt, (int)len) == 1);
    assert(EVP_EncryptFinal_ex(ctx, ct + outl, &finl) == 1);
    assert(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag) == 1);
    EVP_CIPHER_CTX_free(ctx);
}

static bool ref_open(const EVP_CIPHER *evp, const uint8_t *key, const uint8_t nonce[static 12],
                     const uint8_t *ct, size_t len, const uint8_t tag[static 16], uint8_t *pt) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int outl = 0, finl = 0;
    assert(ctx != nullptr);
    assert(EVP_DecryptInit_ex(ctx, evp, nullptr, nullptr, nullptr) == 1);
    assert(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr) == 1);
    assert(EVP_DecryptInit_ex(ctx, nullptr, nullptr, key, nonce) == 1);
    if (len > 0) assert(EVP_DecryptUpdate(ctx, pt, &outl, ct, (int)len) == 1);
    assert(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, (void *)tag) == 1);
    int ok = EVP_DecryptFinal_ex(ctx, pt + outl, &finl);
    EVP_CIPHER_CTX_free(ctx);
    return ok == 1;
}

static bool send_all(int fd, const uint8_t *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        sent += (size_t)n;
    }
    return true;
}

static bool recv_exact(int fd, uint8_t *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(fd, buf + got, len - got, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        got += (size_t)n;
    }
    return true;
}

static int connect_loopback4(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_in sin = { .sin_family = AF_INET, .sin_port = htons(port) };
    assert(inet_pton(AF_INET, "127.0.0.1", &sin.sin_addr) == 1);
    assert(connect(fd, (struct sockaddr *)&sin, sizeof(sin)) == 0);
    return fd;
}

static int connect_loopback6(uint16_t port) {
    int fd = socket(AF_INET6, SOCK_STREAM, 0);
    assert(fd >= 0);
    struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_in6 sin6 = { .sin6_family = AF_INET6, .sin6_port = htons(port) };
    assert(inet_pton(AF_INET6, "::1", &sin6.sin6_addr) == 1);
    assert(connect(fd, (struct sockaddr *)&sin6, sizeof(sin6)) == 0);
    return fd;
}

/* ---- Backend Mock Servers (IPv4 & IPv6) ---- */

typedef struct {
    int listen_fd;
    uint16_t port;
    atomic_bool stop;
    bool half_close_mode;
    pthread_t tid;
} mock_tcp_srv_t;

static void *mock_tcp_client_worker(void *arg) {
    int *p = arg;
    int fd = p[0];
    bool hc_mode = p[1] != 0;
    free(p);

    struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    if (!hc_mode) {
        uint8_t buf[8'192];
        for (;;) {
            ssize_t n = recv(fd, buf, sizeof(buf), 0);
            if (n <= 0) break;
            if (!send_all(fd, buf, (size_t)n)) break;
        }
    } else {
        uint8_t buf[4'096];
        size_t total = 0;
        for (;;) {
            ssize_t n = recv(fd, buf, sizeof(buf), 0);
            if (n <= 0) break;
            total += (size_t)n;
        }
        char reply[128] = {};
        int rlen = snprintf(reply, sizeof(reply), "HALFCLOSE_OK:%zu", total);
        (void)send_all(fd, (const uint8_t *)reply, (size_t)rlen);
    }

    close(fd);
    return nullptr;
}

static void *mock_tcp_accept_loop(void *arg) {
    mock_tcp_srv_t *m = arg;
    while (!atomic_load(&m->stop)) {
        int cfd = accept(m->listen_fd, nullptr, nullptr);
        if (cfd < 0) {
            if (atomic_load(&m->stop)) break;
            continue;
        }
        int *p = malloc(2 * sizeof(int));
        p[0] = cfd;
        p[1] = m->half_close_mode ? 1 : 0;
        pthread_t wtid;
        pthread_create(&wtid, nullptr, mock_tcp_client_worker, p);
        pthread_detach(wtid);
    }
    return nullptr;
}

static void mock_tcp_start(mock_tcp_srv_t *m, int family, bool half_close_mode) {
    *m = (mock_tcp_srv_t){ .half_close_mode = half_close_mode };
    m->listen_fd = socket(family, SOCK_STREAM, 0);
    assert(m->listen_fd >= 0);
    int on = 1;
    setsockopt(m->listen_fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));

    if (family == AF_INET) {
        struct sockaddr_in sin = {
            .sin_family = AF_INET,
            .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
        };
        assert(bind(m->listen_fd, (struct sockaddr *)&sin, sizeof(sin)) == 0);
        assert(listen(m->listen_fd, 64) == 0);
        socklen_t slen = sizeof(sin);
        assert(getsockname(m->listen_fd, (struct sockaddr *)&sin, &slen) == 0);
        m->port = ntohs(sin.sin_port);
    } else {
        setsockopt(m->listen_fd, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof(on));
        struct sockaddr_in6 sin6 = {
            .sin6_family = AF_INET6,
            .sin6_addr = in6addr_loopback,
        };
        assert(bind(m->listen_fd, (struct sockaddr *)&sin6, sizeof(sin6)) == 0);
        assert(listen(m->listen_fd, 64) == 0);
        socklen_t slen = sizeof(sin6);
        assert(getsockname(m->listen_fd, (struct sockaddr *)&sin6, &slen) == 0);
        m->port = ntohs(sin6.sin6_port);
    }

    assert(pthread_create(&m->tid, nullptr, mock_tcp_accept_loop, m) == 0);
}

static void mock_tcp_stop(mock_tcp_srv_t *m) {
    atomic_store(&m->stop, true);
    shutdown(m->listen_fd, SHUT_RDWR);
    close(m->listen_fd);
    pthread_join(m->tid, nullptr);
}

typedef struct {
    int fd;
    uint16_t port;
    atomic_bool stop;
    pthread_t tid;
} mock_udp_srv_t;

static void *mock_udp_loop(void *arg) {
    mock_udp_srv_t *m = arg;
    uint8_t buf[4'096];
    while (!atomic_load(&m->stop)) {
        struct sockaddr_storage sa = {};
        socklen_t slen = sizeof(sa);
        ssize_t n = recvfrom(m->fd, buf, sizeof(buf), 0, (struct sockaddr *)&sa, &slen);
        if (n <= 0) {
            if (atomic_load(&m->stop)) break;
            continue;
        }
        (void)sendto(m->fd, buf, (size_t)n, 0, (struct sockaddr *)&sa, slen);
    }
    return nullptr;
}

static void mock_udp_start(mock_udp_srv_t *m, int family) {
    *m = (mock_udp_srv_t){};
    m->fd = socket(family, SOCK_DGRAM, 0);
    assert(m->fd >= 0);
    struct timeval tv = { .tv_sec = 0, .tv_usec = 100'000 };
    setsockopt(m->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    if (family == AF_INET) {
        struct sockaddr_in sin = {
            .sin_family = AF_INET,
            .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
        };
        assert(bind(m->fd, (struct sockaddr *)&sin, sizeof(sin)) == 0);
        socklen_t slen = sizeof(sin);
        assert(getsockname(m->fd, (struct sockaddr *)&sin, &slen) == 0);
        m->port = ntohs(sin.sin_port);
    } else {
        int on = 1;
        setsockopt(m->fd, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof(on));
        struct sockaddr_in6 sin6 = {
            .sin6_family = AF_INET6,
            .sin6_addr = in6addr_loopback,
        };
        assert(bind(m->fd, (struct sockaddr *)&sin6, sizeof(sin6)) == 0);
        socklen_t slen = sizeof(sin6);
        assert(getsockname(m->fd, (struct sockaddr *)&sin6, &slen) == 0);
        m->port = ntohs(sin6.sin6_port);
    }

    assert(pthread_create(&m->tid, nullptr, mock_udp_loop, m) == 0);
}

static void mock_udp_stop(mock_udp_srv_t *m) {
    atomic_store(&m->stop, true);
    pthread_join(m->tid, nullptr);
    close(m->fd);
}

/* ---- Shadowsocks Test Server Environment (Dual-Stack ::) ---- */

typedef struct {
    ss_evloop_t *loop;
    ss_dns_t *dns;
    ss_crypto_t crypto;
    ss_replay_filter_t replay;
    ss_tcp_server_t *tcp;
    ss_udp_server_t *udp;
    pthread_t tid;
} ss_test_env_t;

static void *ss_loop_thread(void *arg) {
    ss_test_env_t *env = arg;
    while (ss_evloop_is_running(env->loop)) {
        (void)ss_evloop_poll(env->loop, 50);
    }
    return nullptr;
}

static void ss_env_start(ss_test_env_t *env, const char *bind_addr,
                         const char *method, const char *password, bool ipv6_first) {
    *env = (ss_test_env_t){};
    assert(ss_crypto_init(&env->crypto, method, password));
    assert(ss_replay_init_custom(&env->replay, 16, 10'000));
    env->loop = ss_evloop_create();
    assert(env->loop != nullptr);
    env->dns = ss_dns_create(env->loop, 2, ipv6_first);
    assert(env->dns != nullptr);
    env->tcp = ss_tcp_server_create(env->loop, env->dns, &env->crypto, &env->replay,
                                    bind_addr, 0, 30, 1'024);
    assert(env->tcp != nullptr);
    env->udp = ss_udp_server_create(env->loop, env->dns, &env->crypto, &env->replay,
                                    bind_addr, 0, 60, 256);
    assert(env->udp != nullptr);
    assert(pthread_create(&env->tid, nullptr, ss_loop_thread, env) == 0);
}

static void ss_env_stop(ss_test_env_t *env) {
    ss_evloop_stop(env->loop);
    pthread_join(env->tid, nullptr);
    ss_udp_server_destroy(env->udp);
    ss_tcp_server_destroy(env->tcp);
    ss_dns_destroy(env->dns);
    ss_evloop_destroy(env->loop);
    ss_replay_free(&env->replay);
    ss_crypto_clear(&env->crypto);
}

/* ---- Independent Reference SIP022 Client ---- */

typedef struct {
    const ss_cipher_info_t *info;
    uint8_t psk[32];
    uint8_t req_salt[32];
    uint8_t tx_subkey[32];
    uint8_t tx_nonce[12];
    bool rx_initialized;
    uint8_t rx_subkey[32];
    uint8_t rx_nonce[12];
} client2022_tcp_t;

static void c2022_tcp_send_handshake(client2022_tcp_t *c, int fd,
                                     uint64_t ts, const ss_addr_t *target,
                                     uint16_t pad_len,
                                     const uint8_t *init_data, size_t init_len,
                                     ss_buf_t *capture_opt) {
    assert(RAND_bytes(c->req_salt, (int)c->info->salt_len) == 1);
    uint8_t km[64] = {};
    memcpy(km, c->psk, c->info->key_len);
    memcpy(km + c->info->key_len, c->req_salt, c->info->salt_len);
    ss_blake3_derive_key(SS2022_SESSION_SUBKEY_CTX, km, c->info->key_len + c->info->salt_len,
                         c->tx_subkey, c->info->key_len);
    memset(c->tx_nonce, 0, sizeof(c->tx_nonce));
    c->rx_initialized = false;

    ss_buf_t wire = {};
    assert(ss_buf_init(&wire, 1'024));
    assert(ss_buf_append(&wire, c->req_salt, c->info->salt_len));

    uint8_t addr_buf[SS_ADDR_MAX_HEADER_LEN] = {};
    size_t addr_len = 0;
    assert(ss_addr_serialize(target, addr_buf, sizeof(addr_buf), &addr_len));
    size_t var_len = addr_len + 2 + pad_len + init_len;

    uint8_t fix_pt[11] = {}, fix_ct[11 + 16] = {};
    fix_pt[0] = SS2022_TYPE_CLIENT;
    write_u64be_e(fix_pt + 1, ts);
    write_u16be_e(fix_pt + 9, (uint16_t)var_len);
    ref_seal(c->info->evp_fn(), c->tx_subkey, c->tx_nonce, fix_pt, 11, fix_ct, fix_ct + 11);
    inc_nonce_le_e(c->tx_nonce);
    assert(ss_buf_append(&wire, fix_ct, sizeof(fix_ct)));

    uint8_t *var_pt = malloc(var_len);
    uint8_t *var_ct = malloc(var_len + 16);
    memcpy(var_pt, addr_buf, addr_len);
    write_u16be_e(var_pt + addr_len, pad_len);
    if (pad_len > 0) memset(var_pt + addr_len + 2, 0x33, pad_len);
    if (init_len > 0) memcpy(var_pt + addr_len + 2 + pad_len, init_data, init_len);

    ref_seal(c->info->evp_fn(), c->tx_subkey, c->tx_nonce, var_pt, var_len, var_ct, var_ct + var_len);
    inc_nonce_le_e(c->tx_nonce);
    assert(ss_buf_append(&wire, var_ct, var_len + 16));

    if (capture_opt != nullptr) {
        assert(ss_buf_append(capture_opt, ss_buf_read_ptr(&wire), ss_buf_len(&wire)));
    }
    assert(send_all(fd, ss_buf_read_ptr(&wire), ss_buf_len(&wire)));

    free(var_pt);
    free(var_ct);
    ss_buf_free(&wire);
}

static void c2022_tcp_send_data(client2022_tcp_t *c, int fd, const uint8_t *data, size_t len) {
    size_t off = 0;
    while (off < len) {
        size_t clen = len - off;
        if (clen > SS_AEAD2022_MAX_CHUNK) clen = SS_AEAD2022_MAX_CHUNK;
        uint8_t lpt[2] = {}, lct[2 + 16] = {};
        write_u16be_e(lpt, (uint16_t)clen);
        ref_seal(c->info->evp_fn(), c->tx_subkey, c->tx_nonce, lpt, 2, lct, lct + 2);
        inc_nonce_le_e(c->tx_nonce);
        assert(send_all(fd, lct, sizeof(lct)));

        uint8_t *pct = malloc(clen + 16);
        ref_seal(c->info->evp_fn(), c->tx_subkey, c->tx_nonce, data + off, clen, pct, pct + clen);
        inc_nonce_le_e(c->tx_nonce);
        assert(send_all(fd, pct, clen + 16));
        free(pct);
        off += clen;
    }
}

static void c2022_tcp_recv_exact_plain(client2022_tcp_t *c, int fd, uint8_t *out, size_t want_len) {
    size_t got = 0;
    while (got < want_len) {
        uint16_t clen = 0;
        if (!c->rx_initialized) {
            uint8_t rsalt[32] = {};
            assert(recv_exact(fd, rsalt, c->info->salt_len));
            uint8_t km[64] = {};
            memcpy(km, c->psk, c->info->key_len);
            memcpy(km + c->info->key_len, rsalt, c->info->salt_len);
            ss_blake3_derive_key(SS2022_SESSION_SUBKEY_CTX, km, c->info->key_len + c->info->salt_len,
                                 c->rx_subkey, c->info->key_len);
            memset(c->rx_nonce, 0, sizeof(c->rx_nonce));

            size_t hlen = 1 + 8 + c->info->salt_len + 2;
            uint8_t hct[64 + 16] = {}, hpt[64] = {};
            assert(recv_exact(fd, hct, hlen + 16));
            assert(ref_open(c->info->evp_fn(), c->rx_subkey, c->rx_nonce,
                            hct, hlen, hct + hlen, hpt));
            inc_nonce_le_e(c->rx_nonce);

            assert(hpt[0] == SS2022_TYPE_SERVER);
            assert(llabs((long long)time(nullptr) - (long long)read_u64be_e(hpt + 1)) <= 30);
            assert(memcmp(hpt + 9, c->req_salt, c->info->salt_len) == 0);
            clen = read_u16be_e(hpt + 9 + c->info->salt_len);
            c->rx_initialized = true;
        } else {
            uint8_t lct[2 + 16] = {}, lpt[2] = {};
            assert(recv_exact(fd, lct, sizeof(lct)));
            assert(ref_open(c->info->evp_fn(), c->rx_subkey, c->rx_nonce,
                            lct, 2, lct + 2, lpt));
            inc_nonce_le_e(c->rx_nonce);
            clen = read_u16be_e(lpt);
        }

        assert(clen > 0 && got + clen <= want_len);
        uint8_t *pct = malloc((size_t)clen + 16);
        assert(recv_exact(fd, pct, (size_t)clen + 16));
        assert(ref_open(c->info->evp_fn(), c->rx_subkey, c->rx_nonce,
                        pct, clen, pct + clen, out + got));
        inc_nonce_le_e(c->rx_nonce);
        free(pct);
        got += clen;
    }
}

static size_t c2022_udp_encode_req(const ss_cipher_info_t *info, const uint8_t *psk,
                                   const uint8_t csid[static 8], uint64_t pid,
                                   uint16_t pad_len, const ss_addr_t *target,
                                   const uint8_t *payload, size_t payload_len,
                                   uint8_t *out, size_t out_cap) {
    uint8_t addr_buf[SS_ADDR_MAX_HEADER_LEN] = {};
    size_t addr_len = 0;
    assert(ss_addr_serialize(target, addr_buf, sizeof(addr_buf), &addr_len));

    if (info->type == SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305) {
        size_t blen = 8 + 8 + 1 + 8 + 2 + pad_len + addr_len + payload_len;
        size_t total = 24 + blen + 16;
        assert(total <= out_cap && RAND_bytes(out, 24) == 1);
        uint8_t *body = malloc(blen);
        size_t p = 0;
        memcpy(body + p, csid, 8); p += 8;
        write_u64be_e(body + p, pid); p += 8;
        body[p++] = SS2022_TYPE_CLIENT;
        write_u64be_e(body + p, (uint64_t)time(nullptr)); p += 8;
        write_u16be_e(body + p, pad_len); p += 2;
        if (pad_len > 0) { memset(body + p, 0x77, pad_len); p += pad_len; }
        memcpy(body + p, addr_buf, addr_len); p += addr_len;
        if (payload_len > 0) { memcpy(body + p, payload, payload_len); p += payload_len; }
        assert(ss_xchacha20_poly1305_seal(psk, out, nullptr, 0, body, p, out + 24, out + 24 + p));
        free(body);
        return total;
    }

    uint8_t sep[16] = {};
    memcpy(sep, csid, 8);
    write_u64be_e(sep + 8, pid);
    assert(ss_aes_ecb_block(psk, info->key_len, sep, out, true));

    uint8_t km[40] = {}, subkey[32] = {};
    memcpy(km, psk, info->key_len);
    memcpy(km + info->key_len, csid, 8);
    ss_blake3_derive_key(SS2022_SESSION_SUBKEY_CTX, km, info->key_len + 8, subkey, info->key_len);

    size_t blen = 1 + 8 + 2 + pad_len + addr_len + payload_len;
    assert(16 + blen + 16 <= out_cap);
    uint8_t *body = malloc(blen);
    size_t p = 0;
    body[p++] = SS2022_TYPE_CLIENT;
    write_u64be_e(body + p, (uint64_t)time(nullptr)); p += 8;
    write_u16be_e(body + p, pad_len); p += 2;
    if (pad_len > 0) { memset(body + p, 0x77, pad_len); p += pad_len; }
    memcpy(body + p, addr_buf, addr_len); p += addr_len;
    if (payload_len > 0) { memcpy(body + p, payload, payload_len); p += payload_len; }
    ref_seal(info->evp_fn(), subkey, sep + 4, body, p, out + 16, out + 16 + p);
    free(body);
    return 16 + p + 16;
}

static size_t c2022_udp_decode_resp(const ss_cipher_info_t *info, const uint8_t *psk,
                                    const uint8_t expected_csid[static 8],
                                    const uint8_t *pkt, size_t pkt_len,
                                    ss_addr_t *src_out,
                                    uint8_t *payload_out, size_t payload_cap) {
    uint8_t body[4'096] = {};
    size_t body_len = 0, hdr_off = 0;

    if (info->type == SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305) {
        assert(pkt_len > 24 + 16);
        body_len = pkt_len - 24 - 16;
        assert(ss_xchacha20_poly1305_open(psk, pkt, nullptr, 0,
                                         pkt + 24, body_len, pkt + 24 + body_len, body));
        hdr_off = 16;
    } else {
        assert(pkt_len > 16 + 16);
        uint8_t sep[16] = {};
        assert(ss_aes_ecb_block(psk, info->key_len, pkt, sep, false));
        uint8_t km[40] = {}, subkey[32] = {};
        memcpy(km, psk, info->key_len);
        memcpy(km + info->key_len, sep, 8);
        ss_blake3_derive_key(SS2022_SESSION_SUBKEY_CTX, km, info->key_len + 8, subkey, info->key_len);

        body_len = pkt_len - 16 - 16;
        assert(ref_open(info->evp_fn(), subkey, sep + 4,
                        pkt + 16, body_len, pkt + 16 + body_len, body));
        hdr_off = 0;
    }

    assert(body[hdr_off] == SS2022_TYPE_SERVER);
    assert(llabs((long long)time(nullptr) - (long long)read_u64be_e(body + hdr_off + 1)) <= 30);
    assert(memcmp(body + hdr_off + 9, expected_csid, 8) == 0);
    uint16_t pad_len = read_u16be_e(body + hdr_off + 17);
    assert(pad_len <= SS2022_MAX_PADDING_LEN);

    size_t addr_off = hdr_off + 19 + pad_len;
    size_t consumed = 0;
    assert(ss_addr_parse(body + addr_off, body_len - addr_off, src_out, &consumed) == SS_ADDR_OK);
    size_t data_len = body_len - addr_off - consumed;
    assert(data_len <= payload_cap);
    memcpy(payload_out, body + addr_off + consumed, data_len);
    return data_len;
}

static void run_e2e_2017(const char *method, uint16_t echo_tcp4, uint16_t echo_udp4) {
    ss_test_env_t env = {};
    ss_env_start(&env, "::", method, "e2e-2017-secret", false);

    /* TCP over dual-stack :: from IPv4 client */
    {
        int fd = connect_loopback4(ss_tcp_server_port(env.tcp));
        ss_aead_stream_t s = {};
        ss_buf_t tx = {}, rx_ct = {}, rx_pt = {};
        assert(ss_aead_stream_init(&s, &env.crypto));
        assert(ss_buf_init(&tx, 4'096));
        assert(ss_buf_init(&rx_ct, 4'096));
        assert(ss_buf_init(&rx_pt, 4'096));

        ss_addr_t target = { .atyp = SS_ATYP_IPV4, .port = echo_tcp4 };
        assert(inet_pton(AF_INET, "127.0.0.1", &target.host.ipv4) == 1);
        uint8_t hdr[32] = {};
        size_t hlen = 0;
        assert(ss_addr_serialize(&target, hdr, sizeof(hdr), &hlen));

        static constexpr size_t DATA_LEN = 64 * 1024;
        uint8_t *buf = malloc(hlen + DATA_LEN);
        memcpy(buf, hdr, hlen);
        for (size_t i = 0; i < DATA_LEN; i++) buf[hlen + i] = (uint8_t)((i * 31 + 7) & 0xFFU);

        assert(ss_aead_stream_encrypt(&s, buf, hlen + DATA_LEN, &tx) == SS_CRYPTO_OK);
        assert(send_all(fd, ss_buf_read_ptr(&tx), ss_buf_len(&tx)));

        while (ss_buf_len(&rx_pt) < DATA_LEN) {
            uint8_t tmp[8'192];
            ssize_t n = recv(fd, tmp, sizeof(tmp), 0);
            assert(n > 0);
            assert(ss_buf_append(&rx_ct, tmp, (size_t)n));
            assert(ss_aead_stream_decrypt(&s, &rx_ct, &rx_pt, nullptr) == SS_CRYPTO_OK);
        }
        assert(memcmp(ss_buf_read_ptr(&rx_pt), buf + hlen, DATA_LEN) == 0);

        free(buf);
        ss_buf_free(&tx);
        ss_buf_free(&rx_ct);
        ss_buf_free(&rx_pt);
        ss_aead_stream_free(&s);
        close(fd);
    }

    /* UDP over dual-stack :: from IPv4 client */
    {
        int ufd = socket(AF_INET, SOCK_DGRAM, 0);
        assert(ufd >= 0);
        struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
        setsockopt(ufd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

        struct sockaddr_in ss_sa = {
            .sin_family = AF_INET,
            .sin_port = htons(ss_udp_server_port(env.udp)),
        };
        assert(inet_pton(AF_INET, "127.0.0.1", &ss_sa.sin_addr) == 1);

        ss_addr_t target = { .atyp = SS_ATYP_IPV4, .port = echo_udp4 };
        assert(inet_pton(AF_INET, "127.0.0.1", &target.host.ipv4) == 1);

        uint8_t plain[256] = {}, cipher[512] = {}, rct[512] = {}, rpt[512] = {};
        size_t hlen = 0, clen = 0, plen = 0;
        assert(ss_addr_serialize(&target, plain, sizeof(plain), &hlen));
        const char *umsg = "2017-dualstack-udp";
        memcpy(plain + hlen, umsg, strlen(umsg));
        assert(ss_aead_udp_encrypt(&env.crypto, plain, hlen + strlen(umsg),
                                   cipher, sizeof(cipher), &clen) == SS_CRYPTO_OK);
        assert(sendto(ufd, cipher, clen, 0, (struct sockaddr *)&ss_sa, sizeof(ss_sa)) == (ssize_t)clen);

        ssize_t rn = recvfrom(ufd, rct, sizeof(rct), 0, nullptr, nullptr);
        assert(rn > 0);
        assert(ss_aead_udp_decrypt(&env.crypto, nullptr, rct, (size_t)rn, rpt, sizeof(rpt), &plen) == SS_CRYPTO_OK);
        ss_addr_t src = {};
        size_t consumed = 0;
        assert(ss_addr_parse(rpt, plen, &src, &consumed) == SS_ADDR_OK);
        assert(src.port == echo_udp4 && plen - consumed == strlen(umsg));
        assert(memcmp(rpt + consumed, umsg, strlen(umsg)) == 0);
        close(ufd);
    }

    ss_env_stop(&env);
    printf("[PASS] e2e AEAD-2017 dual-stack (%s)\n", method);
}

static void run_e2e_sip022_dualstack(const char *method,
                                     uint16_t echo_tcp4, uint16_t echo_tcp6,
                                     uint16_t hc_tcp4,
                                     uint16_t echo_udp4, uint16_t echo_udp6) {
    const ss_cipher_info_t *info = ss_cipher_find(method);
    uint8_t psk[32] = {};
    char psk_b64[64] = {};
    assert(RAND_bytes(psk, (int)info->key_len) == 1);
    assert(ss_base64_encode(psk, info->key_len, psk_b64, sizeof(psk_b64), nullptr));

    ss_test_env_t env = {};
    ss_env_start(&env, "::", method, psk_b64, false);

    uint16_t ss_tcp = ss_tcp_server_port(env.tcp);
    uint16_t ss_udp = ss_udp_server_port(env.udp);

    /* 1. IPv4 client -> IPv4 target (150 KiB TCP + replay capture) */
    ss_buf_t captured = {};
    assert(ss_buf_init(&captured, 256));
    {
        int fd = connect_loopback4(ss_tcp);
        client2022_tcp_t cli = { .info = info };
        memcpy(cli.psk, psk, info->key_len);

        ss_addr_t target = { .atyp = SS_ATYP_IPV4, .port = echo_tcp4 };
        assert(inet_pton(AF_INET, "127.0.0.1", &target.host.ipv4) == 1);

        const char *init_msg = "sip022-v4-to-v4";
        c2022_tcp_send_handshake(&cli, fd, (uint64_t)time(nullptr), &target, 45,
                                 (const uint8_t *)init_msg, strlen(init_msg), &captured);

        uint8_t init_rx[64] = {};
        c2022_tcp_recv_exact_plain(&cli, fd, init_rx, strlen(init_msg));
        assert(memcmp(init_rx, init_msg, strlen(init_msg)) == 0);

        static constexpr size_t BIG_LEN = 150 * 1024;
        uint8_t *big = malloc(BIG_LEN);
        uint8_t *rx = malloc(BIG_LEN);
        for (size_t i = 0; i < BIG_LEN; i++) big[i] = (uint8_t)((i * 97 + 13) & 0xFFU);

        c2022_tcp_send_data(&cli, fd, big, BIG_LEN);
        c2022_tcp_recv_exact_plain(&cli, fd, rx, BIG_LEN);
        assert(memcmp(rx, big, BIG_LEN) == 0);

        free(big);
        free(rx);
        close(fd);
    }

    /* 2. TCP Salt Replay & Expired Timestamp Rejection */
    {
        int fd = connect_loopback4(ss_tcp);
        assert(send_all(fd, ss_buf_read_ptr(&captured), ss_buf_len(&captured)));
        uint8_t tmp[32];
        ssize_t n = recv(fd, tmp, sizeof(tmp), 0);
        assert(n == 0 || (n < 0 && errno == ECONNRESET));
        close(fd);
        ss_buf_free(&captured);

        fd = connect_loopback6(ss_tcp);
        client2022_tcp_t cli = { .info = info };
        memcpy(cli.psk, psk, info->key_len);
        ss_addr_t target = { .atyp = SS_ATYP_IPV6, .port = echo_tcp6 };
        assert(inet_pton(AF_INET6, "::1", &target.host.ipv6) == 1);
        c2022_tcp_send_handshake(&cli, fd, (uint64_t)time(nullptr) - 90, &target, 30, nullptr, 0, nullptr);
        n = recv(fd, tmp, sizeof(tmp), 0);
        assert(n == 0 || (n < 0 && errno == ECONNRESET));
        close(fd);
    }

    /* 3. IPv6 client -> IPv6 target (ATYP=0x04) + Cross-family IPv4 <-> IPv6 TCP */
    {
        struct { bool cli_v6; bool dst_v6; const char *tag; } cases[3] = {
            { true,  true,  "sip022-tcp-v6-to-v6" },
            { false, true,  "sip022-tcp-v4-to-v6" },
            { true,  false, "sip022-tcp-v6-to-v4" },
        };
        for (size_t i = 0; i < 3; i++) {
            int fd = cases[i].cli_v6 ? connect_loopback6(ss_tcp) : connect_loopback4(ss_tcp);
            client2022_tcp_t cli = { .info = info };
            memcpy(cli.psk, psk, info->key_len);

            ss_addr_t target = {};
            if (cases[i].dst_v6) {
                target.atyp = SS_ATYP_IPV6;
                assert(inet_pton(AF_INET6, "::1", &target.host.ipv6) == 1);
                target.port = echo_tcp6;
            } else {
                target.atyp = SS_ATYP_IPV4;
                assert(inet_pton(AF_INET, "127.0.0.1", &target.host.ipv4) == 1);
                target.port = echo_tcp4;
            }

            c2022_tcp_send_handshake(&cli, fd, (uint64_t)time(nullptr), &target, 64,
                                     (const uint8_t *)cases[i].tag, strlen(cases[i].tag), nullptr);
            uint8_t rx[64] = {};
            c2022_tcp_recv_exact_plain(&cli, fd, rx, strlen(cases[i].tag));
            assert(memcmp(rx, cases[i].tag, strlen(cases[i].tag)) == 0);
            close(fd);
        }
    }

    /* 4. Domain ("localhost") + 0 initial payload (padding only) + Half-close */
    {
        int fd = connect_loopback6(ss_tcp);
        client2022_tcp_t cli = { .info = info };
        memcpy(cli.psk, psk, info->key_len);

        ss_addr_t target = { .atyp = SS_ATYP_DOMAIN, .domain_len = 9, .port = hc_tcp4 };
        strcpy(target.host.domain, "localhost");

        c2022_tcp_send_handshake(&cli, fd, (uint64_t)time(nullptr), &target, 128, nullptr, 0, nullptr);
        uint8_t body[1'200];
        memset(body, 'Z', sizeof(body));
        c2022_tcp_send_data(&cli, fd, body, sizeof(body));
        assert(shutdown(fd, SHUT_WR) == 0);

        const char *expected = "HALFCLOSE_OK:1200";
        uint8_t rx[64] = {};
        c2022_tcp_recv_exact_plain(&cli, fd, rx, strlen(expected));
        assert(memcmp(rx, expected, strlen(expected)) == 0);
        close(fd);
    }

    /* 5. UDP SIP022: IPv4->IPv4, IPv6->IPv6, IPv4->IPv6, IPv6->IPv4 + Out-of-order + Replay Drop */
    {
        int ufd4 = socket(AF_INET, SOCK_DGRAM, 0);
        int ufd6 = socket(AF_INET6, SOCK_DGRAM, 0);
        assert(ufd4 >= 0 && ufd6 >= 0);
        struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
        setsockopt(ufd4, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(ufd6, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

        struct sockaddr_in ss_sa4 = { .sin_family = AF_INET, .sin_port = htons(ss_udp) };
        assert(inet_pton(AF_INET, "127.0.0.1", &ss_sa4.sin_addr) == 1);
        struct sockaddr_in6 ss_sa6 = { .sin6_family = AF_INET6, .sin6_port = htons(ss_udp) };
        assert(inet_pton(AF_INET6, "::1", &ss_sa6.sin6_addr) == 1);

        uint8_t csid[8] = {};
        assert(RAND_bytes(csid, sizeof(csid)) == 1);

        /* 5a: IPv4 client -> IPv4 target (pkt_id = 0) */
        ss_addr_t t4 = { .atyp = SS_ATYP_IPV4, .port = echo_udp4 };
        assert(inet_pton(AF_INET, "127.0.0.1", &t4.host.ipv4) == 1);
        ss_addr_t t6 = { .atyp = SS_ATYP_IPV6, .port = echo_udp6 };
        assert(inet_pton(AF_INET6, "::1", &t6.host.ipv6) == 1);

        uint8_t pkt[1'024] = {}, rbuf[1'024] = {}, dec[512] = {};
        const char *m0 = "udp-v4-to-v4";
        size_t len0 = c2022_udp_encode_req(info, psk, csid, 0, 20, &t4,
                                           (const uint8_t *)m0, strlen(m0), pkt, sizeof(pkt));
        assert(sendto(ufd4, pkt, len0, 0, (struct sockaddr *)&ss_sa4, sizeof(ss_sa4)) == (ssize_t)len0);
        ssize_t rn = recvfrom(ufd4, rbuf, sizeof(rbuf), 0, nullptr, nullptr);
        assert(rn > 0);
        ss_addr_t src = {};
        size_t dlen = c2022_udp_decode_resp(info, psk, csid, rbuf, (size_t)rn, &src, dec, sizeof(dec));
        assert(src.atyp == SS_ATYP_IPV4 && src.port == echo_udp4 && dlen == strlen(m0));
        assert(memcmp(dec, m0, dlen) == 0);

        /* 5b: IPv4 client -> IPv6 target (pkt_id = 5, out-of-order jump + cross-family) */
        const char *m5 = "udp-v4-to-v6";
        size_t len5 = c2022_udp_encode_req(info, psk, csid, 5, 10, &t6,
                                           (const uint8_t *)m5, strlen(m5), pkt, sizeof(pkt));
        assert(sendto(ufd4, pkt, len5, 0, (struct sockaddr *)&ss_sa4, sizeof(ss_sa4)) == (ssize_t)len5);
        rn = recvfrom(ufd4, rbuf, sizeof(rbuf), 0, nullptr, nullptr);
        assert(rn > 0);
        dlen = c2022_udp_decode_resp(info, psk, csid, rbuf, (size_t)rn, &src, dec, sizeof(dec));
        assert(src.atyp == SS_ATYP_IPV6 && src.port == echo_udp6 && dlen == strlen(m5));
        assert(memcmp(dec, m5, dlen) == 0);

        /* 5c: IPv6 client -> IPv6 target (new session, pkt_id = 3) */
        uint8_t csid6[8] = {};
        assert(RAND_bytes(csid6, sizeof(csid6)) == 1);
        const char *m6 = "udp-v6-to-v6";
        size_t len6 = c2022_udp_encode_req(info, psk, csid6, 3, 15, &t6,
                                           (const uint8_t *)m6, strlen(m6), pkt, sizeof(pkt));
        assert(sendto(ufd6, pkt, len6, 0, (struct sockaddr *)&ss_sa6, sizeof(ss_sa6)) == (ssize_t)len6);
        rn = recvfrom(ufd6, rbuf, sizeof(rbuf), 0, nullptr, nullptr);
        assert(rn > 0);
        dlen = c2022_udp_decode_resp(info, psk, csid6, rbuf, (size_t)rn, &src, dec, sizeof(dec));
        assert(src.atyp == SS_ATYP_IPV6 && src.port == echo_udp6 && dlen == strlen(m6));
        assert(memcmp(dec, m6, dlen) == 0);

        /* 5d: IPv6 client -> IPv4 target (out-of-order pkt_id = 1) */
        const char *m64 = "udp-v6-to-v4";
        uint8_t pkt_rep[1'024] = {};
        size_t len64 = c2022_udp_encode_req(info, psk, csid6, 1, 0, &t4,
                                            (const uint8_t *)m64, strlen(m64), pkt_rep, sizeof(pkt_rep));
        assert(sendto(ufd6, pkt_rep, len64, 0, (struct sockaddr *)&ss_sa6, sizeof(ss_sa6)) == (ssize_t)len64);
        rn = recvfrom(ufd6, rbuf, sizeof(rbuf), 0, nullptr, nullptr);
        assert(rn > 0);
        dlen = c2022_udp_decode_resp(info, psk, csid6, rbuf, (size_t)rn, &src, dec, sizeof(dec));
        assert(src.atyp == SS_ATYP_IPV4 && src.port == echo_udp4 && dlen == strlen(m64));
        assert(memcmp(dec, m64, dlen) == 0);

        /* 5e: Replay pkt_id = 1 on csid6 -> MUST be dropped */
        struct timeval short_tv = { .tv_sec = 0, .tv_usec = 200'000 };
        setsockopt(ufd6, SOL_SOCKET, SO_RCVTIMEO, &short_tv, sizeof(short_tv));
        assert(sendto(ufd6, pkt_rep, len64, 0, (struct sockaddr *)&ss_sa6, sizeof(ss_sa6)) == (ssize_t)len64);
        assert(recvfrom(ufd6, rbuf, sizeof(rbuf), 0, nullptr, nullptr) < 0);

        close(ufd4);
        close(ufd6);
    }

    ss_env_stop(&env);
    printf("[PASS] e2e SIP022 dual-stack (%s): TCP/UDP v4<->v4, v6<->v6, v4<->v6, DNS, half-close, replay\n", method);
}

/* Single-process multi-port E2E: 1 evloop + 1 DNS + 1 shared replay filter serving 3 ports */
static void run_e2e_multiport(uint16_t echo_tcp4, uint16_t echo_tcp6,
                              uint16_t echo_udp4, uint16_t echo_udp6) {
    const char *methods[3] = {
        "2022-blake3-aes-128-gcm",
        "2022-blake3-aes-256-gcm",
        "2022-blake3-chacha20-poly1305",
    };
    const ss_cipher_info_t *infos[3] = {};
    uint8_t psks[3][32] = {};
    char psk_b64[3][64] = {};

    ss_evloop_t *loop = ss_evloop_create();
    assert(loop != nullptr);
    ss_dns_t *dns = ss_dns_create(loop, 2, false);
    assert(dns != nullptr);
    ss_replay_filter_t replay = {};
    assert(ss_replay_init_custom(&replay, 16, 10'000));

    ss_crypto_t cryptos[3] = {};
    ss_tcp_server_t *tcps[3] = {};
    ss_udp_server_t *udps[3] = {};

    for (size_t i = 0; i < 3; i++) {
        infos[i] = ss_cipher_find(methods[i]);
        assert(infos[i] != nullptr);
        assert(RAND_bytes(psks[i], (int)infos[i]->key_len) == 1);
        assert(ss_base64_encode(psks[i], infos[i]->key_len, psk_b64[i], sizeof(psk_b64[i]), nullptr));
        assert(ss_crypto_init(&cryptos[i], methods[i], psk_b64[i]));
        tcps[i] = ss_tcp_server_create(loop, dns, &cryptos[i], &replay, "::", 0, 30, 256);
        udps[i] = ss_udp_server_create(loop, dns, &cryptos[i], &replay, "::", 0, 60, 128);
        assert(tcps[i] != nullptr && udps[i] != nullptr);
    }

    ss_test_env_t fake_env = { .loop = loop };
    pthread_t tid;
    assert(pthread_create(&tid, nullptr, ss_loop_thread, &fake_env) == 0);

    /* Exercise all 3 ports simultaneously over IPv4 & IPv6 (TCP + UDP) */
    for (size_t i = 0; i < 3; i++) {
        bool use_v6 = (i % 2 == 1);
        uint16_t tp = ss_tcp_server_port(tcps[i]);
        uint16_t up = ss_udp_server_port(udps[i]);

        /* TCP test */
        int fd = use_v6 ? connect_loopback6(tp) : connect_loopback4(tp);
        client2022_tcp_t cli = { .info = infos[i] };
        memcpy(cli.psk, psks[i], infos[i]->key_len);

        ss_addr_t target = {};
        if (use_v6) {
            target.atyp = SS_ATYP_IPV6;
            assert(inet_pton(AF_INET6, "::1", &target.host.ipv6) == 1);
            target.port = echo_tcp6;
        } else {
            target.atyp = SS_ATYP_IPV4;
            assert(inet_pton(AF_INET, "127.0.0.1", &target.host.ipv4) == 1);
            target.port = echo_tcp4;
        }

        char msg[64] = {};
        snprintf(msg, sizeof(msg), "multiport-tcp-slot-%zu-%s", i, methods[i]);
        c2022_tcp_send_handshake(&cli, fd, (uint64_t)time(nullptr), &target, 32,
                                 (const uint8_t *)msg, strlen(msg), nullptr);
        uint8_t rx[64] = {};
        c2022_tcp_recv_exact_plain(&cli, fd, rx, strlen(msg));
        assert(memcmp(rx, msg, strlen(msg)) == 0);
        close(fd);

        /* UDP test */
        int ufd = socket(use_v6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
        assert(ufd >= 0);
        struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
        setsockopt(ufd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

        struct sockaddr_storage ss_sa = {};
        socklen_t ss_len = 0;
        if (use_v6) {
            struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&ss_sa;
            s6->sin6_family = AF_INET6;
            s6->sin6_port = htons(up);
            assert(inet_pton(AF_INET6, "::1", &s6->sin6_addr) == 1);
            ss_len = sizeof(*s6);
            target.port = echo_udp6;
        } else {
            struct sockaddr_in *s4 = (struct sockaddr_in *)&ss_sa;
            s4->sin_family = AF_INET;
            s4->sin_port = htons(up);
            assert(inet_pton(AF_INET, "127.0.0.1", &s4->sin_addr) == 1);
            ss_len = sizeof(*s4);
            target.port = echo_udp4;
        }

        uint8_t csid[8] = {}, pkt[1'024] = {}, rbuf[1'024] = {}, dec[512] = {};
        assert(RAND_bytes(csid, sizeof(csid)) == 1);
        snprintf(msg, sizeof(msg), "multiport-udp-slot-%zu", i);
        size_t plen = c2022_udp_encode_req(infos[i], psks[i], csid, 0, 12, &target,
                                           (const uint8_t *)msg, strlen(msg), pkt, sizeof(pkt));
        assert(sendto(ufd, pkt, plen, 0, (struct sockaddr *)&ss_sa, ss_len) == (ssize_t)plen);
        ssize_t rn = recvfrom(ufd, rbuf, sizeof(rbuf), 0, nullptr, nullptr);
        assert(rn > 0);
        ss_addr_t src = {};
        size_t dlen = c2022_udp_decode_resp(infos[i], psks[i], csid, rbuf, (size_t)rn,
                                            &src, dec, sizeof(dec));
        assert(dlen == strlen(msg) && memcmp(dec, msg, dlen) == 0);
        close(ufd);
    }

    /* Cross-port isolation: sending Port 1's PSK to Port 0 must be rejected */
    {
        int fd = connect_loopback4(ss_tcp_server_port(tcps[0]));
        client2022_tcp_t wrong_cli = { .info = infos[0] };
        memcpy(wrong_cli.psk, psks[1], infos[0]->key_len);
        ss_addr_t target = { .atyp = SS_ATYP_IPV4, .port = echo_tcp4 };
        assert(inet_pton(AF_INET, "127.0.0.1", &target.host.ipv4) == 1);
        c2022_tcp_send_handshake(&wrong_cli, fd, (uint64_t)time(nullptr), &target, 16, nullptr, 0, nullptr);
        uint8_t tmp[32];
        ssize_t n = recv(fd, tmp, sizeof(tmp), 0);
        assert(n == 0 || (n < 0 && errno == ECONNRESET));
        close(fd);
    }

    ss_evloop_stop(loop);
    pthread_join(tid, nullptr);
    for (size_t i = 0; i < 3; i++) {
        ss_udp_server_destroy(udps[i]);
        ss_tcp_server_destroy(tcps[i]);
        ss_crypto_clear(&cryptos[i]);
    }
    ss_dns_destroy(dns);
    ss_evloop_destroy(loop);
    ss_replay_free(&replay);

    printf("[PASS] e2e multi-port single-process (3 SIP022 ports on ::, TCP+UDP, v4+v6, cross-port key isolation)\n");
}

typedef struct {
    ss_evloop_t *loop;
    ss_dns_t *dns;
    ss_crypto_t crypto;
    ss_replay_filter_t replay;
    ss_local_udp_t *ludp;
    ss_local_tcp_t *ltcp;
    pthread_t tid;
} local_env_t;

static void *local_loop_thread(void *arg) {
    local_env_t *e = arg;
    while (ss_evloop_is_running(e->loop)) {
        (void)ss_evloop_poll(e->loop, 50);
    }
    return nullptr;
}

static void run_e2e_local_client(const char *method, const char *remote_host,
                                 uint16_t echo_tcp4, uint16_t echo_tcp6, uint16_t hc_tcp4,
                                 uint16_t echo_udp4, uint16_t echo_udp6) {
    const ss_cipher_info_t *info = ss_cipher_find(method);
    assert(info != nullptr);

    char pw[64] = {};
    if (info->is_aead2022) {
        uint8_t raw[32] = {};
        assert(RAND_bytes(raw, (int)info->key_len) == 1);
        assert(ss_base64_encode(raw, info->key_len, pw, sizeof(pw), nullptr));
    } else {
        snprintf(pw, sizeof(pw), "e2e-local-pw-%s", method);
    }

    /* 1. Start real ss-server on dual-stack [::] */
    ss_test_env_t srv = {};
    ss_env_start(&srv, "::", method, pw, false);
    uint16_t srv_tcp_port = ss_tcp_server_port(srv.tcp);
    uint16_t srv_udp_port = ss_udp_server_port(srv.udp);

    /* 2. Start real ss-local (SOCKS5 + HTTP/HTTPS + dedicated HTTP port + UDP ASSOCIATE) */
    local_env_t loc = {};
    assert(ss_crypto_init(&loc.crypto, method, pw));
    assert(ss_replay_init_custom(&loc.replay, 14, 2'000));
    loc.loop = ss_evloop_create();
    assert(loc.loop != nullptr);
    loc.dns = ss_dns_create(loc.loop, 2, false);
    assert(loc.dns != nullptr);

    loc.ludp = ss_local_udp_create(loc.loop, loc.dns, &loc.crypto, &loc.replay,
                                   "127.0.0.1", 0, remote_host, srv_udp_port, 60, 64);
    assert(loc.ludp != nullptr);

    /* Probe an available ephemeral port for the optional dedicated HTTP listener */
    int probe_fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(probe_fd >= 0);
    struct sockaddr_in probe_sa = { .sin_family = AF_INET };
    assert(inet_pton(AF_INET, "127.0.0.1", &probe_sa.sin_addr) == 1);
    assert(bind(probe_fd, (struct sockaddr *)&probe_sa, sizeof(probe_sa)) == 0);
    socklen_t probe_len = sizeof(probe_sa);
    assert(getsockname(probe_fd, (struct sockaddr *)&probe_sa, &probe_len) == 0);
    uint16_t extra_http_port = ntohs(probe_sa.sin_port);
    close(probe_fd);

    loc.ltcp = ss_local_tcp_create(loc.loop, loc.dns, &loc.crypto, &loc.replay, loc.ludp,
                                   "127.0.0.1", 0, extra_http_port,
                                   remote_host, srv_tcp_port, 30, 128);
    assert(loc.ltcp != nullptr);
    uint16_t loc_port = ss_local_tcp_port(loc.ltcp);
    uint16_t loc_http_port = ss_local_tcp_http_port(loc.ltcp);
    assert(loc_port > 0 && loc_http_port == extra_http_port);

    assert(pthread_create(&loc.tid, nullptr, local_loop_thread, &loc) == 0);

    /* A. SOCKS5 CONNECT -> IPv4 echo (128 KiB streaming) */
    {
        int fd = connect_loopback4(loc_port);
        uint8_t greet[3] = { 0x05, 0x01, 0x00 };
        assert(send_all(fd, greet, sizeof(greet)));
        uint8_t grep[2] = {};
        assert(recv_exact(fd, grep, sizeof(grep)));
        assert(grep[0] == 0x05 && grep[1] == 0x00);

        uint8_t req[10] = {
            0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1,
            (uint8_t)(echo_tcp4 >> 8), (uint8_t)(echo_tcp4 & 0xFFU)
        };
        assert(send_all(fd, req, sizeof(req)));
        uint8_t rep[10] = {};
        assert(recv_exact(fd, rep, sizeof(rep)));
        assert(rep[0] == 0x05 && rep[1] == 0x00);

        static constexpr size_t BIG = 128 * 1024;
        uint8_t *tx = malloc(BIG);
        uint8_t *rx = malloc(BIG);
        for (size_t i = 0; i < BIG; i++) tx[i] = (uint8_t)((i * 73 + 19) & 0xFFU);
        assert(send_all(fd, tx, BIG));
        assert(recv_exact(fd, rx, BIG));
        assert(memcmp(tx, rx, BIG) == 0);
        free(tx);
        free(rx);
        close(fd);
    }

    /* B. SOCKS5 CONNECT -> IPv6 echo (ATYP=0x04) */
    {
        int fd = connect_loopback4(loc_port);
        uint8_t greet[3] = { 0x05, 0x01, 0x00 };
        assert(send_all(fd, greet, sizeof(greet)));
        uint8_t grep[2] = {};
        assert(recv_exact(fd, grep, sizeof(grep)));
        assert(grep[0] == 0x05 && grep[1] == 0x00);

        uint8_t req[22] = { 0x05, 0x01, 0x00, 0x04 };
        req[19] = 1; /* ::1 */
        req[20] = (uint8_t)(echo_tcp6 >> 8);
        req[21] = (uint8_t)(echo_tcp6 & 0xFFU);
        assert(send_all(fd, req, sizeof(req)));
        uint8_t rep[10] = {};
        assert(recv_exact(fd, rep, sizeof(rep)));
        assert(rep[0] == 0x05 && rep[1] == 0x00);

        const char *msg = "socks5-ipv6-roundtrip";
        assert(send_all(fd, (const uint8_t *)msg, strlen(msg)));
        uint8_t rx[64] = {};
        assert(recv_exact(fd, rx, strlen(msg)));
        assert(memcmp(rx, msg, strlen(msg)) == 0);
        close(fd);
    }

    /* C. SOCKS5 CONNECT -> Domain ("localhost") + Half-close */
    {
        int fd = connect_loopback4(loc_port);
        uint8_t greet[3] = { 0x05, 0x01, 0x00 };
        assert(send_all(fd, greet, sizeof(greet)));
        uint8_t grep[2] = {};
        assert(recv_exact(fd, grep, sizeof(grep)));

        uint8_t req[16] = { 0x05, 0x01, 0x00, 0x03, 9 };
        memcpy(req + 5, "localhost", 9);
        req[14] = (uint8_t)(hc_tcp4 >> 8);
        req[15] = (uint8_t)(hc_tcp4 & 0xFFU);
        assert(send_all(fd, req, sizeof(req)));
        uint8_t rep[10] = {};
        assert(recv_exact(fd, rep, sizeof(rep)));
        assert(rep[0] == 0x05 && rep[1] == 0x00);

        uint8_t body[900];
        memset(body, 'K', sizeof(body));
        assert(send_all(fd, body, sizeof(body)));
        assert(shutdown(fd, SHUT_WR) == 0);

        const char *exp = "HALFCLOSE_OK:900";
        uint8_t rx[64] = {};
        assert(recv_exact(fd, rx, strlen(exp)));
        assert(memcmp(rx, exp, strlen(exp)) == 0);
        close(fd);
    }

    /* D. HTTP CONNECT (multiplexed on loc_port -> IPv4, and on dedicated loc_http_port -> [::1]) */
    {
        uint16_t proxy_ports[2] = { loc_port, loc_http_port };
        for (int k = 0; k < 2; k++) {
            int fd = connect_loopback4(proxy_ports[k]);
            char req[256] = {};
            if (k == 0) {
                snprintf(req, sizeof(req),
                         "CONNECT 127.0.0.1:%u HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n\r\n",
                         (unsigned)echo_tcp4, (unsigned)echo_tcp4);
            } else {
                snprintf(req, sizeof(req),
                         "CONNECT [::1]:%u HTTP/1.1\r\nHost: [::1]:%u\r\n\r\n",
                         (unsigned)echo_tcp6, (unsigned)echo_tcp6);
            }
            assert(send_all(fd, (const uint8_t *)req, strlen(req)));

            char hdr[256] = {};
            size_t hlen = 0;
            while (hlen + 1 < sizeof(hdr)) {
                ssize_t n = recv(fd, hdr + hlen, 1, 0);
                assert(n == 1);
                hlen++;
                hdr[hlen] = '\0';
                if (hlen >= 4 && memcmp(hdr + hlen - 4, "\r\n\r\n", 4) == 0) break;
            }
            assert(strstr(hdr, "200 Connection Established") != nullptr);

            const char *msg = "https-connect-tunnel-data";
            assert(send_all(fd, (const uint8_t *)msg, strlen(msg)));
            uint8_t rx[64] = {};
            assert(recv_exact(fd, rx, strlen(msg)));
            assert(memcmp(rx, msg, strlen(msg)) == 0);
            close(fd);
        }
    }

    /* E. Plain HTTP Proxy (absolute-form URI rewritten to origin-form, Proxy-Connection stripped) */
    {
        int fd = connect_loopback4(loc_http_port);
        char req[256] = {};
        snprintf(req, sizeof(req),
                 "GET http://127.0.0.1:%u/hello?x=1 HTTP/1.1\r\n"
                 "Host: 127.0.0.1:%u\r\n"
                 "Proxy-Connection: keep-alive\r\n\r\n",
                 (unsigned)echo_tcp4, (unsigned)echo_tcp4);
        assert(send_all(fd, (const uint8_t *)req, strlen(req)));
        assert(shutdown(fd, SHUT_WR) == 0);

        char rx[512] = {};
        size_t total = 0;
        while (total + 1 < sizeof(rx)) {
            ssize_t n = recv(fd, rx + total, sizeof(rx) - 1 - total, 0);
            if (n <= 0) break;
            total += (size_t)n;
        }
        rx[total] = '\0';
        assert(strstr(rx, "GET /hello?x=1 HTTP/1.1\r\n") != nullptr);
        assert(strstr(rx, "Proxy-Connection") == nullptr);
        assert(strstr(rx, "Connection: close\r\n") != nullptr);
        close(fd);
    }

    /* F. Built-in /proxy.pac endpoint */
    {
        int fd = connect_loopback4(loc_http_port);
        const char *req = "GET /proxy.pac HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        assert(send_all(fd, (const uint8_t *)req, strlen(req)));

        char rx[2048] = {};
        size_t total = 0;
        while (total + 1 < sizeof(rx)) {
            ssize_t n = recv(fd, rx + total, sizeof(rx) - 1 - total, 0);
            if (n <= 0) break;
            total += (size_t)n;
        }
        rx[total] = '\0';
        assert(strstr(rx, "200 OK") != nullptr);
        assert(strstr(rx, "application/x-ns-proxy-autoconfig") != nullptr);
        assert(strstr(rx, "FindProxyForURL") != nullptr);
        char expect_socks[64] = {};
        snprintf(expect_socks, sizeof(expect_socks), "SOCKS5 127.0.0.1:%u", (unsigned)loc_port);
        assert(strstr(rx, expect_socks) != nullptr);
        close(fd);
    }

    /* G. SOCKS5 UDP ASSOCIATE -> IPv4 & IPv6 UDP echo targets */
    {
        /* Give async DNS a brief moment if remote_host is a domain name */
        if (strcmp(remote_host, "localhost") == 0) {
            struct timespec ts = { .tv_sec = 0, .tv_nsec = 50'000'000L };
            nanosleep(&ts, nullptr);
        }

        int cfd = connect_loopback4(loc_port);
        uint8_t greet[3] = { 0x05, 0x01, 0x00 };
        assert(send_all(cfd, greet, sizeof(greet)));
        uint8_t grep[2] = {};
        assert(recv_exact(cfd, grep, sizeof(grep)));
        assert(grep[0] == 0x05 && grep[1] == 0x00);

        uint8_t ureq[10] = { 0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
        assert(send_all(cfd, ureq, sizeof(ureq)));
        uint8_t urep[10] = {};
        assert(recv_exact(cfd, urep, sizeof(urep)));
        assert(urep[0] == 0x05 && urep[1] == 0x00 && urep[3] == 0x01);
        uint16_t udp_relay_port = (uint16_t)(((uint16_t)urep[8] << 8) | urep[9]);
        assert(udp_relay_port == ss_local_udp_port(loc.ludp));

        int ufd = socket(AF_INET, SOCK_DGRAM, 0);
        assert(ufd >= 0);
        struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
        setsockopt(ufd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

        struct sockaddr_in relay_sa = { .sin_family = AF_INET, .sin_port = htons(udp_relay_port) };
        memcpy(&relay_sa.sin_addr, urep + 4, 4);

        /* IPv4 UDP target via SOCKS5 UDP ASSOCIATE */
        const char *m4 = "socks5-udp-v4";
        uint8_t dpkt[128] = { 0x00, 0x00, 0x00, 0x01, 127, 0, 0, 1,
                              (uint8_t)(echo_udp4 >> 8), (uint8_t)(echo_udp4 & 0xFFU) };
        memcpy(dpkt + 10, m4, strlen(m4));
        assert(sendto(ufd, dpkt, 10 + strlen(m4), 0, (struct sockaddr *)&relay_sa, sizeof(relay_sa)) == (ssize_t)(10 + strlen(m4)));

        uint8_t rbuf[256] = {};
        ssize_t rn = recvfrom(ufd, rbuf, sizeof(rbuf), 0, nullptr, nullptr);
        assert(rn == (ssize_t)(10 + strlen(m4)));
        assert(rbuf[0] == 0 && rbuf[1] == 0 && rbuf[2] == 0 && rbuf[3] == 0x01);
        assert(memcmp(rbuf + 10, m4, strlen(m4)) == 0);

        /* IPv6 UDP target via SOCKS5 UDP ASSOCIATE */
        const char *m6 = "socks5-udp-v6";
        uint8_t dpkt6[128] = { 0x00, 0x00, 0x00, 0x04 };
        dpkt6[19] = 1; /* ::1 */
        dpkt6[20] = (uint8_t)(echo_udp6 >> 8);
        dpkt6[21] = (uint8_t)(echo_udp6 & 0xFFU);
        memcpy(dpkt6 + 22, m6, strlen(m6));
        assert(sendto(ufd, dpkt6, 22 + strlen(m6), 0, (struct sockaddr *)&relay_sa, sizeof(relay_sa)) == (ssize_t)(22 + strlen(m6)));

        rn = recvfrom(ufd, rbuf, sizeof(rbuf), 0, nullptr, nullptr);
        assert(rn == (ssize_t)(22 + strlen(m6)));
        assert(rbuf[0] == 0 && rbuf[1] == 0 && rbuf[2] == 0 && rbuf[3] == 0x04);
        assert(memcmp(rbuf + 22, m6, strlen(m6)) == 0);

        close(ufd);
        close(cfd);
    }

    ss_evloop_stop(loc.loop);
    pthread_join(loc.tid, nullptr);
    ss_local_tcp_destroy(loc.ltcp);
    ss_local_udp_destroy(loc.ludp);
    ss_dns_destroy(loc.dns);
    ss_evloop_destroy(loc.loop);
    ss_replay_free(&loc.replay);
    ss_crypto_clear(&loc.crypto);

    ss_env_stop(&srv);
    printf("[PASS] e2e ss-local <-> ss-server (%s, upstream=%s): SOCKS5 TCP/UDP v4+v6, HTTP CONNECT, HTTP plain, /proxy.pac\n",
           method, remote_host);
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    ss_log_set_level(SS_LOG_ERROR);

    mock_tcp_srv_t echo_tcp4 = {}, echo_tcp6 = {}, hc_tcp4 = {};
    mock_udp_srv_t echo_udp4 = {}, echo_udp6 = {};
    mock_tcp_start(&echo_tcp4, AF_INET, false);
    mock_tcp_start(&echo_tcp6, AF_INET6, false);
    mock_tcp_start(&hc_tcp4, AF_INET, true);
    mock_udp_start(&echo_udp4, AF_INET);
    mock_udp_start(&echo_udp6, AF_INET6);

    run_e2e_2017("aes-256-gcm", echo_tcp4.port, echo_udp4.port);
    run_e2e_2017("chacha20-ietf-poly1305", echo_tcp4.port, echo_udp4.port);

    run_e2e_sip022_dualstack("2022-blake3-aes-128-gcm",
                             echo_tcp4.port, echo_tcp6.port, hc_tcp4.port,
                             echo_udp4.port, echo_udp6.port);
    run_e2e_sip022_dualstack("2022-blake3-aes-256-gcm",
                             echo_tcp4.port, echo_tcp6.port, hc_tcp4.port,
                             echo_udp4.port, echo_udp6.port);
    run_e2e_sip022_dualstack("2022-blake3-chacha20-poly1305",
                             echo_tcp4.port, echo_tcp6.port, hc_tcp4.port,
                             echo_udp4.port, echo_udp6.port);

    run_e2e_multiport(echo_tcp4.port, echo_tcp6.port, echo_udp4.port, echo_udp6.port);

    run_e2e_local_client("2022-blake3-aes-256-gcm", "::1",
                         echo_tcp4.port, echo_tcp6.port, hc_tcp4.port,
                         echo_udp4.port, echo_udp6.port);
    run_e2e_local_client("2022-blake3-chacha20-poly1305", "127.0.0.1",
                         echo_tcp4.port, echo_tcp6.port, hc_tcp4.port,
                         echo_udp4.port, echo_udp6.port);
    run_e2e_local_client("aes-256-gcm", "localhost",
                         echo_tcp4.port, echo_tcp6.port, hc_tcp4.port,
                         echo_udp4.port, echo_udp6.port);

    mock_udp_stop(&echo_udp6);
    mock_udp_stop(&echo_udp4);
    mock_tcp_stop(&hc_tcp4);
    mock_tcp_stop(&echo_tcp6);
    mock_tcp_stop(&echo_tcp4);

    printf("All C23 IPv4+IPv6 E2E tests passed!\n");
    return 0;
}
