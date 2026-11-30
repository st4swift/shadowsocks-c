#ifndef SS_SYSPROXY_H
#define SS_SYSPROXY_H

#include <stddef.h>
#include <stdint.h>

typedef enum : uint8_t {
    SS_PROXY_BACKEND_AUTO = 0,
    SS_PROXY_BACKEND_MACOS,
    SS_PROXY_BACKEND_GNOME,
    SS_PROXY_BACKEND_KDE,
    SS_PROXY_BACKEND_NM,
    SS_PROXY_BACKEND_ENV,
} ss_sysproxy_backend_t;

typedef struct {
    char host[256];
    uint16_t socks_port;
    uint16_t http_port;      /* 0 or equal to socks_port when multiplexed */
    bool socks_only;         /* true = configure SOCKS5 only, skip HTTP/HTTPS */
    char service[128];       /* macOS service (e.g. "Wi-Fi") or Linux NM Wi-Fi name; ""/"auto" = auto */
    ss_sysproxy_backend_t backend;
} ss_sysproxy_cfg_t;

typedef struct {
    bool active;
    ss_sysproxy_backend_t used_backend;
    bool also_nm;
    char resolved_host[256];
    uint16_t socks_port;
    uint16_t http_port;
    bool socks_only;
    char resolved_service[128];
    char resolved_device[64];
    char env_file_path[512];
} ss_sysproxy_state_t;

void ss_sysproxy_normalize_host(const char *bind_addr, char *out, size_t out_cap);

[[nodiscard]] bool ss_sysproxy_parse_backend(const char *name, ss_sysproxy_backend_t *out);
[[nodiscard]] const char *ss_sysproxy_backend_name(ss_sysproxy_backend_t backend);

[[nodiscard]] bool ss_sysproxy_enable(const ss_sysproxy_cfg_t *cfg, ss_sysproxy_state_t *state);
[[nodiscard]] bool ss_sysproxy_disable(ss_sysproxy_state_t *state, const ss_sysproxy_cfg_t *fallback_cfg);
[[nodiscard]] bool ss_sysproxy_print_status(const ss_sysproxy_cfg_t *cfg);
void ss_sysproxy_print_env(const ss_sysproxy_cfg_t *cfg);

#endif /* SS_SYSPROXY_H */
