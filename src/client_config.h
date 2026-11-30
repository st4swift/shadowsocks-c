#ifndef SS_CLIENT_CONFIG_H
#define SS_CLIENT_CONFIG_H

#include "config.h"
#include "sysproxy.h"

#include <stddef.h>
#include <stdint.h>

typedef enum : uint8_t {
    SS_CLIENT_ACTION_RUN = 0,
    SS_CLIENT_ACTION_PROXY_ON,
    SS_CLIENT_ACTION_PROXY_OFF,
    SS_CLIENT_ACTION_PROXY_STATUS,
    SS_CLIENT_ACTION_PRINT_ENV,
} ss_client_action_t;

typedef struct {
    ss_client_action_t action;

    /* Remote Shadowsocks server */
    char server[256];
    uint16_t server_port;
    char password[256];
    char method[64];

    /* Local proxy listener */
    char local_addr[256];
    uint16_t local_port;
    uint16_t http_port; /* 0 = multiplexed SOCKS5 + HTTP/HTTPS on local_port */

    /* Runtime */
    int timeout;
    bool enable_udp;
    bool ipv6_first;
    int dns_workers;
    size_t max_conns;
    bool verbose;

    /* System / Wi-Fi network proxy */
    bool sys_proxy;
    bool proxy_socks_only;
    char proxy_service[128];
    ss_sysproxy_backend_t proxy_backend;
} ss_client_cfg_t;

void ss_client_cfg_init_defaults(ss_client_cfg_t *cfg);
void ss_client_cfg_clear(ss_client_cfg_t *cfg);
[[nodiscard]] bool ss_client_cfg_load_json(ss_client_cfg_t *cfg, const char *path);
[[nodiscard]] ss_cfg_status_t ss_client_cfg_parse_args(ss_client_cfg_t *cfg, int argc, char **argv);
void ss_client_cfg_to_sysproxy(const ss_client_cfg_t *cfg, uint16_t bound_socks_port,
                               uint16_t bound_http_port, ss_sysproxy_cfg_t *out);
void ss_client_cfg_print_usage(const char *prog);

#endif /* SS_CLIENT_CONFIG_H */
