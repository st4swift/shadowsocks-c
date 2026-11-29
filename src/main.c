#include "config.h"
#include "crypto.h"
#include "dns.h"
#include "evloop.h"
#include "log.h"
#include "replay.h"
#include "tcp_relay.h"
#include "udp_relay.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct {
    ss_crypto_t crypto;
    ss_tcp_server_t *tcp;
    ss_udp_server_t *udp;
} ss_port_instance_t;

static int g_sig_pipe[2] = { -1, -1 };

static void handle_signal(int signo) {
    uint8_t b = (uint8_t)(signo & 0xFF);
    if (g_sig_pipe[1] >= 0) {
        [[maybe_unused]] ssize_t wr = write(g_sig_pipe[1], &b, 1);
    }
}

static void on_signal_pipe(ss_evloop_t *loop,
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
    ss_config_t cfg = {};
    ss_cfg_status_t parse_rc = ss_config_parse_args(&cfg, argc, argv);
    if (parse_rc != SS_CFG_OK) {
        return (parse_rc == SS_CFG_HELP) ? 0 : 1;
    }

    if (cfg.verbose) {
        ss_log_set_level(SS_LOG_DEBUG);
    }

    signal(SIGPIPE, SIG_IGN);

    ss_replay_filter_t replay = {};
    if (!ss_replay_init(&replay)) {
        LOG_E("Failed to initialize replay filter");
        ss_config_clear(&cfg);
        return 1;
    }

    ss_evloop_t *loop = ss_evloop_create();
    if (loop == nullptr) {
        LOG_E("Failed to create event loop");
        ss_replay_free(&replay);
        ss_config_clear(&cfg);
        return 1;
    }

    if (pipe(g_sig_pipe) != 0 ||
        !ss_set_nonblock_cloexec(g_sig_pipe[0]) ||
        !ss_set_nonblock_cloexec(g_sig_pipe[1]) ||
        !ss_evloop_add(loop, g_sig_pipe[0], SS_EV_READ, on_signal_pipe, nullptr)) {
        LOG_E("Failed to initialize signal pipe");
        if (g_sig_pipe[0] >= 0) close(g_sig_pipe[0]);
        if (g_sig_pipe[1] >= 0) close(g_sig_pipe[1]);
        ss_evloop_destroy(loop);
        ss_replay_free(&replay);
        ss_config_clear(&cfg);
        return 1;
    }

    struct sigaction sa = { .sa_handler = handle_signal };
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGTERM, &sa, nullptr);

    ss_dns_t *dns = nullptr;
    ss_port_instance_t *instances = nullptr;
    size_t num_instances = cfg.num_servers;
    int exit_code = 1;

    dns = ss_dns_create(loop, cfg.dns_workers, cfg.ipv6_first);
    if (dns == nullptr) {
        LOG_E("Failed to initialize async DNS resolver");
        goto done;
    }

    instances = calloc(num_instances, sizeof(ss_port_instance_t));
    if (instances == nullptr) {
        LOG_E("Out of memory allocating %zu port instances", num_instances);
        goto done;
    }

    LOG_I("Shadowsocks C23 server starting (backend=%s, ports=%zu, ipv6_first=%s)",
          ss_evloop_backend_name(), num_instances, cfg.ipv6_first ? "true" : "false");

    for (size_t i = 0; i < num_instances; i++) {
        const ss_server_cfg_t *sc = &cfg.servers[i];
        ss_port_instance_t *inst = &instances[i];

        if (!ss_crypto_init(&inst->crypto, sc->method, sc->password)) {
            LOG_E("Port %u: failed to initialize cipher '%s' (for SIP022, password must be an exact-length Base64 PSK)",
                  (unsigned)sc->server_port, sc->method);
            goto done;
        }

        if (sc->enable_tcp) {
            inst->tcp = ss_tcp_server_create(loop, dns, &inst->crypto, &replay,
                                             sc->server, sc->server_port,
                                             sc->timeout, sc->max_conns);
            if (inst->tcp == nullptr) {
                goto done;
            }
        }

        if (sc->enable_udp) {
            uint16_t udp_port = sc->server_port;
            if (udp_port == 0 && inst->tcp != nullptr) {
                udp_port = ss_tcp_server_port(inst->tcp);
            }
            int udp_timeout = inst->crypto.info->is_aead2022
                ? (sc->timeout < 60 ? 60 : sc->timeout)
                : (sc->timeout < 60 ? sc->timeout : 60);
            inst->udp = ss_udp_server_create(loop, dns, &inst->crypto, &replay,
                                             sc->server, udp_port,
                                             udp_timeout, 1'024);
            if (inst->udp == nullptr) {
                goto done;
            }
        }

        uint16_t bound_port = inst->tcp ? ss_tcp_server_port(inst->tcp)
                                        : ss_udp_server_port(inst->udp);
        const char *mode_str = (inst->tcp && inst->udp) ? "TCP+UDP"
                             : (inst->tcp ? "TCP" : "UDP");
        LOG_I("Listening [%s]:%u (%s, protocol=%s, method=%s, timeout=%ds)",
              sc->server, (unsigned)bound_port, mode_str,
              inst->crypto.info->is_aead2022 ? "SIP022" : "AEAD-2017",
              inst->crypto.info->name, sc->timeout);
    }

    /* Cleanse plaintext passwords from config memory immediately after init */
    ss_config_clear(&cfg);

    uint64_t last_tick_ms = ss_now_ms();
    while (ss_evloop_is_running(loop)) {
        if (ss_evloop_poll(loop, 1'000) < 0) {
            LOG_E("Event loop poll error: %s", strerror(errno));
            goto done;
        }
        uint64_t now = ss_now_ms();
        if (now - last_tick_ms >= 1'000ULL) {
            last_tick_ms = now;
            for (size_t i = 0; i < num_instances; i++) {
                if (instances[i].tcp != nullptr) ss_tcp_server_tick(instances[i].tcp, now);
                if (instances[i].udp != nullptr) ss_udp_server_tick(instances[i].udp, now);
            }
        }
    }

    exit_code = 0;

done:
    ss_config_clear(&cfg);
    if (instances != nullptr) {
        for (size_t i = 0; i < num_instances; i++) {
            if (instances[i].udp != nullptr) ss_udp_server_destroy(instances[i].udp);
            if (instances[i].tcp != nullptr) ss_tcp_server_destroy(instances[i].tcp);
            ss_crypto_clear(&instances[i].crypto);
        }
        free(instances);
    }
    if (dns != nullptr) ss_dns_destroy(dns);
    if (g_sig_pipe[0] >= 0) {
        ss_evloop_del(loop, g_sig_pipe[0]);
        close(g_sig_pipe[0]);
        g_sig_pipe[0] = -1;
    }
    if (g_sig_pipe[1] >= 0) {
        close(g_sig_pipe[1]);
        g_sig_pipe[1] = -1;
    }
    ss_evloop_destroy(loop);
    ss_replay_free(&replay);
    LOG_I("Server stopped.");
    return exit_code;
}
