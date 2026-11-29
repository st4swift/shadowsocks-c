#ifndef SS_CONFIG_H
#define SS_CONFIG_H

#include <stddef.h>
#include <stdint.h>

typedef enum : int8_t {
    SS_CFG_ERR  = -1,
    SS_CFG_OK   =  0,
    SS_CFG_HELP =  1,
} ss_cfg_status_t;

typedef struct {
    char server[256];
    uint16_t server_port;
    char password[256];
    char method[64];
    int timeout;
    bool enable_tcp;
    bool enable_udp;
    size_t max_conns;

    bool has_server;
    bool has_method;
    bool has_timeout;
    bool has_mode;
    bool has_max_conns;
} ss_server_cfg_t;

typedef struct {
    /* Top-level defaults (and single-port CLI / JSON fields) */
    char server[256];
    uint16_t server_port;
    char password[256];
    char method[64];
    int timeout;
    bool enable_tcp;
    bool enable_udp;
    size_t max_conns;

    /* Global runtime settings */
    bool ipv6_first;
    int dns_workers;
    bool verbose;

    /* Multi-port endpoints (populated from port_password, servers[], or single-port fallback) */
    ss_server_cfg_t *servers;
    size_t num_servers;
    size_t cap_servers;
    bool has_port_password;
    bool has_servers_array;
} ss_config_t;

void ss_config_init_defaults(ss_config_t *cfg);
void ss_config_clear(ss_config_t *cfg);
[[nodiscard]] bool ss_config_load_json_file(ss_config_t *cfg, const char *path);
[[nodiscard]] bool ss_config_finalize(ss_config_t *cfg);
[[nodiscard]] ss_cfg_status_t ss_config_parse_args(ss_config_t *cfg, int argc, char **argv);
void ss_config_print_usage(const char *prog);

#endif /* SS_CONFIG_H */
