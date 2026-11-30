#include "client_config.h"
#include "crypto.h"
#include "dns.h"
#include "evloop.h"
#include "local_tcp.h"
#include "local_udp.h"
#include "log.h"
#include "replay.h"
#include "sysproxy.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int g_local_sig_pipe[2] = { -1, -1 };

static void handle_local_signal(int signo) {
    uint8_t b = (uint8_t)(signo & 0xFF);
    if (g_local_sig_pipe[1] >= 0) {
        [[maybe_unused]] ssize_t wr = write(g_local_sig_pipe[1], &b, 1);
    }
}

static void on_local_signal_pipe(ss_evloop_t *loop,
                                 int fd,
                                 [[maybe_unused]] uint32_t events,
                                 [[maybe_unused]] void *udata) {
    uint8_t buf[16];
    ssize_t n = read(fd, buf, sizeof(buf));
    if (n > 0) {
        LOG_I("Received signal %u, shutting down gracefully...", (unsigned)buf[0]);
        ss_evloop_stop(loop);
    }
}

int main(int argc, char **argv) {
    ss_client_cfg_t cfg = {};
    ss_cfg_status_t parse_rc = ss_client_cfg_parse_args(&cfg, argc, argv);
    if (parse_rc != SS_CFG_OK) {
        ss_client_cfg_clear(&cfg);
        return (parse_rc == SS_CFG_HELP) ? 0 : 1;
    }

    if (cfg.verbose) {
        ss_log_set_level(SS_LOG_DEBUG);
    }

    /* Handle standalone Wi-Fi / system proxy control commands */
    if (cfg.action != SS_CLIENT_ACTION_RUN) {
        ss_sysproxy_cfg_t sp_cfg = {};
        ss_client_cfg_to_sysproxy(&cfg, cfg.local_port, cfg.http_port, &sp_cfg);
        ss_client_cfg_clear(&cfg);

        switch (cfg.action) {
        case SS_CLIENT_ACTION_PROXY_ON: {
            ss_sysproxy_state_t st = {};
            return ss_sysproxy_enable(&sp_cfg, &st) ? 0 : 1;
        }
        case SS_CLIENT_ACTION_PROXY_OFF:
            return ss_sysproxy_disable(nullptr, &sp_cfg) ? 0 : 1;
        case SS_CLIENT_ACTION_PROXY_STATUS:
            return ss_sysproxy_print_status(&sp_cfg) ? 0 : 1;
        case SS_CLIENT_ACTION_PRINT_ENV:
            ss_sysproxy_print_env(&sp_cfg);
            return 0;
        default:
            return 1;
        }
    }

    signal(SIGPIPE, SIG_IGN);

    ss_crypto_t crypto = {};
    if (!ss_crypto_init(&crypto, cfg.method, cfg.password)) {
        LOG_E("Failed to initialize cipher '%s' (for SIP022, password must be an exact-length Base64 PSK)",
              cfg.method);
        ss_client_cfg_clear(&cfg);
        return 1;
    }

    /* Cleanse plaintext password from config memory right after key init */
    ss_client_cfg_clear(&cfg);

    ss_replay_filter_t replay = {};
    if (!ss_replay_init(&replay)) {
        LOG_E("Failed to initialize replay filter");
        ss_crypto_clear(&crypto);
        return 1;
    }

    ss_evloop_t *loop = ss_evloop_create();
    if (loop == nullptr) {
        LOG_E("Failed to create event loop");
        ss_replay_free(&replay);
        ss_crypto_clear(&crypto);
        return 1;
    }

    if (pipe(g_local_sig_pipe) != 0 ||
        !ss_set_nonblock_cloexec(g_local_sig_pipe[0]) ||
        !ss_set_nonblock_cloexec(g_local_sig_pipe[1]) ||
        !ss_evloop_add(loop, g_local_sig_pipe[0], SS_EV_READ, on_local_signal_pipe, nullptr)) {
        LOG_E("Failed to initialize signal pipe");
        if (g_local_sig_pipe[0] >= 0) close(g_local_sig_pipe[0]);
        if (g_local_sig_pipe[1] >= 0) close(g_local_sig_pipe[1]);
        ss_evloop_destroy(loop);
        ss_replay_free(&replay);
        ss_crypto_clear(&crypto);
        return 1;
    }

    struct sigaction sa = { .sa_handler = handle_local_signal };
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGTERM, &sa, nullptr);
    sigaction(SIGHUP, &sa, nullptr);

    ss_dns_t *dns = nullptr;
    ss_local_udp_t *local_udp = nullptr;
    ss_local_tcp_t *local_tcp = nullptr;
    ss_sysproxy_cfg_t sp_cfg = {};
    ss_sysproxy_state_t sp_state = {};
    int exit_code = 1;

    dns = ss_dns_create(loop, cfg.dns_workers, cfg.ipv6_first);
    if (dns == nullptr) {
        LOG_E("Failed to initialize async DNS resolver");
        goto done;
    }

    if (cfg.enable_udp) {
        int udp_timeout = cfg.timeout < 60 ? 60 : cfg.timeout;
        local_udp = ss_local_udp_create(loop, dns, &crypto, &replay,
                                        cfg.local_addr, cfg.local_port,
                                        cfg.server, cfg.server_port,
                                        udp_timeout, 512);
        if (local_udp == nullptr) {
            goto done;
        }
    }

    local_tcp = ss_local_tcp_create(loop, dns, &crypto, &replay, local_udp,
                                    cfg.local_addr, cfg.local_port, cfg.http_port,
                                    cfg.server, cfg.server_port,
                                    cfg.timeout, cfg.max_conns);
    if (local_tcp == nullptr) {
        goto done;
    }

    uint16_t socks_port = ss_local_tcp_port(local_tcp);
    uint16_t http_port = ss_local_tcp_http_port(local_tcp);

    LOG_I("Shadowsocks C23 client starting (backend=%s, protocol=%s, method=%s, ipv6_first=%s)",
          ss_evloop_backend_name(),
          crypto.info->is_aead2022 ? "SIP022" : "AEAD-2017",
          crypto.info->name,
          cfg.ipv6_first ? "true" : "false");
    LOG_I("Remote server: %s:%u", cfg.server, (unsigned)cfg.server_port);
    if (http_port != socks_port) {
        LOG_I("Local proxy:   SOCKS5=%s:%u (%s), HTTP/HTTPS=%s:%u, PAC=http://%s:%u/proxy.pac",
              cfg.local_addr, (unsigned)socks_port,
              local_udp != nullptr ? "TCP+UDP" : "TCP",
              cfg.local_addr, (unsigned)http_port,
              cfg.local_addr, (unsigned)http_port);
    } else {
        LOG_I("Local proxy:   %s:%u (SOCKS5 %s + HTTP/HTTPS CONNECT + /proxy.pac)",
              cfg.local_addr, (unsigned)socks_port,
              local_udp != nullptr ? "TCP+UDP" : "TCP");
    }

    if (cfg.sys_proxy) {
        ss_client_cfg_to_sysproxy(&cfg, socks_port, http_port, &sp_cfg);
        if (!ss_sysproxy_enable(&sp_cfg, &sp_state)) {
            LOG_E("Failed to enable system/Wi-Fi network proxy (aborting; omit --sys-proxy to run without system proxy)");
            goto done;
        }
        LOG_I("Press Ctrl+C to stop client and automatically disable system/Wi-Fi proxy.");
    }

    uint64_t last_tick_ms = ss_now_ms();
    while (ss_evloop_is_running(loop)) {
        if (ss_evloop_poll(loop, 1'000) < 0) {
            LOG_E("Event loop poll error: %s", strerror(errno));
            goto done;
        }
        uint64_t now = ss_now_ms();
        if (now - last_tick_ms >= 1'000ULL) {
            last_tick_ms = now;
            ss_local_tcp_tick(local_tcp, now);
            if (local_udp != nullptr) {
                ss_local_udp_tick(local_udp, now);
            }
        }
    }

    exit_code = 0;

done:
    if (sp_state.active) {
        (void)ss_sysproxy_disable(&sp_state, &sp_cfg);
    }
    if (local_tcp != nullptr) ss_local_tcp_destroy(local_tcp);
    if (local_udp != nullptr) ss_local_udp_destroy(local_udp);
    if (dns != nullptr) ss_dns_destroy(dns);
    if (g_local_sig_pipe[0] >= 0) {
        ss_evloop_del(loop, g_local_sig_pipe[0]);
        close(g_local_sig_pipe[0]);
        g_local_sig_pipe[0] = -1;
    }
    if (g_local_sig_pipe[1] >= 0) {
        close(g_local_sig_pipe[1]);
        g_local_sig_pipe[1] = -1;
    }
    ss_evloop_destroy(loop);
    ss_replay_free(&replay);
    ss_crypto_clear(&crypto);
    LOG_I("Client stopped.");
    return exit_code;
}
