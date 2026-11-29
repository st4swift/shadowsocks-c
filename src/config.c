#include "config.h"
#include "crypto.h"
#include "log.h"

#include <ctype.h>
#include <errno.h>
#include <openssl/crypto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void ss_config_init_defaults(ss_config_t *cfg) {
    *cfg = (ss_config_t){
        .server = "::",
        .server_port = 8388,
        .method = "2022-blake3-aes-256-gcm",
        .timeout = 300,
        .enable_tcp = true,
        .enable_udp = false,
        .max_conns = 4'096,
        .ipv6_first = false,
        .dns_workers = 4,
        .verbose = false,
    };
}

void ss_config_clear(ss_config_t *cfg) {
    if (cfg == nullptr) {
        return;
    }
    if (cfg->servers != nullptr) {
        OPENSSL_cleanse(cfg->servers, cfg->cap_servers * sizeof(ss_server_cfg_t));
        free(cfg->servers);
        cfg->servers = nullptr;
    }
    cfg->num_servers = 0;
    cfg->cap_servers = 0;
    OPENSSL_cleanse(cfg->password, sizeof(cfg->password));
}

[[nodiscard]] static ss_server_cfg_t *config_append_server(ss_config_t *cfg) {
    if (cfg->num_servers >= cfg->cap_servers) {
        size_t new_cap = cfg->cap_servers ? cfg->cap_servers * 2 : 4;
        ss_server_cfg_t *arr = realloc(cfg->servers, new_cap * sizeof(ss_server_cfg_t));
        if (arr == nullptr) {
            return nullptr;
        }
        memset(arr + cfg->cap_servers, 0, (new_cap - cfg->cap_servers) * sizeof(ss_server_cfg_t));
        cfg->servers = arr;
        cfg->cap_servers = new_cap;
    }
    ss_server_cfg_t *s = &cfg->servers[cfg->num_servers++];
    *s = (ss_server_cfg_t){};
    return s;
}

void ss_config_print_usage(const char *prog) {
    fprintf(stderr,
            "Usage: %s [options]\n"
            "\n"
            "Options:\n"
            "  -c <file>      Path to JSON config file (supports single port, port_password, or servers[])\n"
            "  -s <addr>      Bind address, IPv4 or IPv6 (default: :: dual-stack)\n"
            "  -p <port>      Bind port (default: 8388)\n"
            "  -k <password>  Base64 PSK (SIP022) or password (AEAD-2017)\n"
            "  -m <method>    Cipher method (default: 2022-blake3-aes-256-gcm)\n"
            "                 SIP022:    2022-blake3-aes-128-gcm, 2022-blake3-aes-256-gcm,\n"
            "                            2022-blake3-chacha20-poly1305\n"
            "                 AEAD-2017: aes-128-gcm, aes-192-gcm, aes-256-gcm,\n"
            "                            chacha20-ietf-poly1305\n"
            "  -t <seconds>   Idle connection timeout in seconds (default: 300)\n"
            "  -u             Enable UDP relay alongside TCP\n"
            "  -U             Enable UDP relay only (disable TCP)\n"
            "  -6             Prefer IPv6 (AAAA) over IPv4 (A) for DNS resolution\n"
            "  -v             Enable verbose (DEBUG) logging\n"
            "  -h             Show this help message\n",
            prog != nullptr ? prog : "ss-server");
}

/* ---- Lightweight JSON parser ---- */

typedef struct {
    const char *p;
    const char *end;
} json_cursor_t;

static void json_skip_ws(json_cursor_t *c) {
    while (c->p < c->end && (*c->p == ' ' || *c->p == '\t' || *c->p == '\r' || *c->p == '\n')) {
        c->p++;
    }
}

[[nodiscard]] static bool json_parse_string(json_cursor_t *c, char *out, size_t out_cap) {
    json_skip_ws(c);
    if (c->p >= c->end || *c->p != '"') {
        return false;
    }
    c->p++;

    size_t n = 0;
    while (c->p < c->end) {
        char ch = *c->p++;
        if (ch == '"') {
            if (out != nullptr && out_cap > 0) {
                out[n < out_cap ? n : out_cap - 1] = '\0';
            }
            return true;
        }
        if (ch == '\\') {
            if (c->p >= c->end) {
                return false;
            }
            switch (*c->p++) {
            case '"':  ch = '"';  break;
            case '\\': ch = '\\'; break;
            case '/':  ch = '/';  break;
            case 'b':  ch = '\b'; break;
            case 'f':  ch = '\f'; break;
            case 'n':  ch = '\n'; break;
            case 'r':  ch = '\r'; break;
            case 't':  ch = '\t'; break;
            default:   return false;
            }
        }
        if (out != nullptr && n + 1 < out_cap) {
            out[n++] = ch;
        }
    }
    return false;
}

[[nodiscard]] static bool json_parse_int(json_cursor_t *c, long *out) {
    json_skip_ws(c);
    if (c->p >= c->end) {
        return false;
    }
    char *endptr = nullptr;
    errno = 0;
    long v = strtol(c->p, &endptr, 10);
    if (errno != 0 || endptr == c->p) {
        return false;
    }
    c->p = endptr;
    *out = v;
    return true;
}

[[nodiscard]] static bool json_parse_bool(json_cursor_t *c, bool *out) {
    json_skip_ws(c);
    if (c->end - c->p >= 4 && memcmp(c->p, "true", 4) == 0) {
        c->p += 4;
        *out = true;
        return true;
    }
    if (c->end - c->p >= 5 && memcmp(c->p, "false", 5) == 0) {
        c->p += 5;
        *out = false;
        return true;
    }
    return false;
}

[[nodiscard]] static bool parse_mode_string(const char *mode, bool *enable_tcp, bool *enable_udp) {
    if (strcmp(mode, "tcp_only") == 0) {
        *enable_tcp = true;
        *enable_udp = false;
        return true;
    }
    if (strcmp(mode, "tcp_and_udp") == 0) {
        *enable_tcp = true;
        *enable_udp = true;
        return true;
    }
    if (strcmp(mode, "udp_only") == 0) {
        *enable_tcp = false;
        *enable_udp = true;
        return true;
    }
    return false;
}

[[nodiscard]] static bool json_skip_value(json_cursor_t *c, int depth);

[[nodiscard]] static bool json_skip_value(json_cursor_t *c, int depth) {
    if (depth > 32) {
        return false;
    }
    json_skip_ws(c);
    if (c->p >= c->end) {
        return false;
    }
    char ch = *c->p;
    if (ch == '"') {
        return json_parse_string(c, nullptr, 0);
    }
    if (ch == '{') {
        c->p++;
        json_skip_ws(c);
        if (c->p < c->end && *c->p == '}') {
            c->p++;
            return true;
        }
        for (;;) {
            if (!json_parse_string(c, nullptr, 0)) return false;
            json_skip_ws(c);
            if (c->p >= c->end || *c->p != ':') return false;
            c->p++;
            if (!json_skip_value(c, depth + 1)) return false;
            json_skip_ws(c);
            if (c->p >= c->end) return false;
            if (*c->p == '}') { c->p++; return true; }
            if (*c->p != ',') return false;
            c->p++;
        }
    }
    if (ch == '[') {
        c->p++;
        json_skip_ws(c);
        if (c->p < c->end && *c->p == ']') {
            c->p++;
            return true;
        }
        for (;;) {
            if (!json_skip_value(c, depth + 1)) return false;
            json_skip_ws(c);
            if (c->p >= c->end) return false;
            if (*c->p == ']') { c->p++; return true; }
            if (*c->p != ',') return false;
            c->p++;
        }
    }
    if (c->end - c->p >= 4 && memcmp(c->p, "true", 4) == 0)  { c->p += 4; return true; }
    if (c->end - c->p >= 5 && memcmp(c->p, "false", 5) == 0) { c->p += 5; return true; }
    if (c->end - c->p >= 4 && memcmp(c->p, "null", 4) == 0)  { c->p += 4; return true; }
    if (ch == '-' || isdigit((unsigned char)ch)) {
        char *endptr = nullptr;
        (void)strtod(c->p, &endptr);
        if (endptr == c->p) return false;
        c->p = endptr;
        return true;
    }
    return false;
}

/* Parse "port_password": { "8388": "psk1", "8389": "psk2" } */
[[nodiscard]] static bool json_parse_port_password(json_cursor_t *c, ss_config_t *cfg) {
    json_skip_ws(c);
    if (c->p >= c->end || *c->p != '{') {
        return false;
    }
    c->p++;
    json_skip_ws(c);
    if (c->p < c->end && *c->p == '}') {
        return false; /* empty port_password map is invalid */
    }

    for (;;) {
        char port_key[32] = {};
        if (!json_parse_string(c, port_key, sizeof(port_key))) {
            return false;
        }
        char *endptr = nullptr;
        errno = 0;
        long port = strtol(port_key, &endptr, 10);
        if (errno != 0 || endptr == port_key || *endptr != '\0' || port <= 0 || port > 65'535) {
            return false;
        }

        json_skip_ws(c);
        if (c->p >= c->end || *c->p != ':') {
            return false;
        }
        c->p++;
        json_skip_ws(c);

        ss_server_cfg_t *srv = config_append_server(cfg);
        if (srv == nullptr) {
            return false;
        }
        srv->server_port = (uint16_t)port;
        if (!json_parse_string(c, srv->password, sizeof(srv->password)) || srv->password[0] == '\0') {
            return false;
        }

        json_skip_ws(c);
        if (c->p >= c->end) {
            return false;
        }
        if (*c->p == '}') {
            c->p++;
            return true;
        }
        if (*c->p != ',') {
            return false;
        }
        c->p++;
    }
}

/* Parse "servers": [ { "server_port": ..., "password": ..., "method": ..., ... }, ... ] */
[[nodiscard]] static bool json_parse_servers_array(json_cursor_t *c, ss_config_t *cfg) {
    json_skip_ws(c);
    if (c->p >= c->end || *c->p != '[') {
        return false;
    }
    c->p++;
    json_skip_ws(c);
    if (c->p < c->end && *c->p == ']') {
        return false; /* empty servers array is invalid */
    }

    for (;;) {
        json_skip_ws(c);
        if (c->p >= c->end || *c->p != '{') {
            return false;
        }
        c->p++;
        json_skip_ws(c);
        if (c->p < c->end && *c->p == '}') {
            return false;
        }

        ss_server_cfg_t *srv = config_append_server(cfg);
        if (srv == nullptr) {
            return false;
        }
        bool has_port = false;

        for (;;) {
            char key[64] = {};
            if (!json_parse_string(c, key, sizeof(key))) {
                return false;
            }
            json_skip_ws(c);
            if (c->p >= c->end || *c->p != ':') {
                return false;
            }
            c->p++;
            json_skip_ws(c);

            if (strcmp(key, "server") == 0) {
                if (!json_parse_string(c, srv->server, sizeof(srv->server))) return false;
                srv->has_server = true;
            } else if (strcmp(key, "password") == 0) {
                if (!json_parse_string(c, srv->password, sizeof(srv->password))) return false;
            } else if (strcmp(key, "method") == 0) {
                if (!json_parse_string(c, srv->method, sizeof(srv->method))) return false;
                srv->has_method = true;
            } else if (strcmp(key, "server_port") == 0) {
                long port = 0;
                if (!json_parse_int(c, &port) || port < 0 || port > 65'535) return false;
                srv->server_port = (uint16_t)port;
                has_port = true;
            } else if (strcmp(key, "timeout") == 0) {
                long t = 0;
                if (!json_parse_int(c, &t) || t <= 0 || t > 86'400) return false;
                srv->timeout = (int)t;
                srv->has_timeout = true;
            } else if (strcmp(key, "max_conns") == 0) {
                long mc = 0;
                if (!json_parse_int(c, &mc) || mc <= 0 || mc > 1'000'000) return false;
                srv->max_conns = (size_t)mc;
                srv->has_max_conns = true;
            } else if (strcmp(key, "mode") == 0) {
                char mode[32] = {};
                if (!json_parse_string(c, mode, sizeof(mode)) ||
                    !parse_mode_string(mode, &srv->enable_tcp, &srv->enable_udp)) {
                    return false;
                }
                srv->has_mode = true;
            } else {
                if (!json_skip_value(c, 1)) return false;
            }

            json_skip_ws(c);
            if (c->p >= c->end) {
                return false;
            }
            if (*c->p == '}') {
                c->p++;
                break;
            }
            if (*c->p != ',') {
                return false;
            }
            c->p++;
        }

        if (!has_port || srv->password[0] == '\0') {
            return false;
        }

        json_skip_ws(c);
        if (c->p >= c->end) {
            return false;
        }
        if (*c->p == ']') {
            c->p++;
            return true;
        }
        if (*c->p != ',') {
            return false;
        }
        c->p++;
    }
}

bool ss_config_load_json_file(ss_config_t *cfg, const char *path) {
    FILE *fp = fopen(path, "rb");
    if (fp == nullptr) {
        LOG_E("Failed to open config file '%s': %s", path, strerror(errno));
        return false;
    }

    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return false;
    }
    long fsize = ftell(fp);
    if (fsize < 0 || fsize > 1024 * 1024) {
        LOG_E("Config file '%s' has invalid size", path);
        fclose(fp);
        return false;
    }
    rewind(fp);

    char *buf = malloc((size_t)fsize + 1);
    if (buf == nullptr) {
        fclose(fp);
        return false;
    }
    size_t nread = fread(buf, 1, (size_t)fsize, fp);
    fclose(fp);
    buf[nread] = '\0';

    json_cursor_t cur = { .p = buf, .end = buf + nread };
    json_skip_ws(&cur);
    if (cur.p >= cur.end || *cur.p != '{') {
        LOG_E("Config JSON must be an object");
        free(buf);
        return false;
    }
    cur.p++;
    json_skip_ws(&cur);

    if (cur.p < cur.end && *cur.p == '}') {
        free(buf);
        return true;
    }

    for (;;) {
        char key[64] = {};
        if (!json_parse_string(&cur, key, sizeof(key))) {
            LOG_E("Invalid JSON key in '%s'", path);
            free(buf);
            return false;
        }
        json_skip_ws(&cur);
        if (cur.p >= cur.end || *cur.p != ':') {
            LOG_E("Expected ':' after key '%s' in '%s'", key, path);
            free(buf);
            return false;
        }
        cur.p++;
        json_skip_ws(&cur);

        if (strcmp(key, "server") == 0) {
            if (!json_parse_string(&cur, cfg->server, sizeof(cfg->server))) goto bad_val;
        } else if (strcmp(key, "password") == 0) {
            if (!json_parse_string(&cur, cfg->password, sizeof(cfg->password))) goto bad_val;
        } else if (strcmp(key, "method") == 0) {
            if (!json_parse_string(&cur, cfg->method, sizeof(cfg->method))) goto bad_val;
        } else if (strcmp(key, "server_port") == 0) {
            long port = 0;
            if (!json_parse_int(&cur, &port) || port < 0 || port > 65'535) goto bad_val;
            cfg->server_port = (uint16_t)port;
        } else if (strcmp(key, "timeout") == 0) {
            long t = 0;
            if (!json_parse_int(&cur, &t) || t <= 0 || t > 86'400) goto bad_val;
            cfg->timeout = (int)t;
        } else if (strcmp(key, "max_conns") == 0) {
            long mc = 0;
            if (!json_parse_int(&cur, &mc) || mc <= 0 || mc > 1'000'000) goto bad_val;
            cfg->max_conns = (size_t)mc;
        } else if (strcmp(key, "dns_workers") == 0) {
            long nw = 0;
            if (!json_parse_int(&cur, &nw) || nw <= 0 || nw > 64) goto bad_val;
            cfg->dns_workers = (int)nw;
        } else if (strcmp(key, "ipv6_first") == 0) {
            if (!json_parse_bool(&cur, &cfg->ipv6_first)) goto bad_val;
        } else if (strcmp(key, "port_password") == 0) {
            if (cfg->has_port_password || cfg->has_servers_array) {
                LOG_E("Cannot combine 'port_password' and 'servers' in '%s'", path);
                free(buf);
                return false;
            }
            if (!json_parse_port_password(&cur, cfg)) goto bad_val;
            cfg->has_port_password = true;
        } else if (strcmp(key, "servers") == 0) {
            if (cfg->has_port_password || cfg->has_servers_array) {
                LOG_E("Cannot combine 'servers' and 'port_password' in '%s'", path);
                free(buf);
                return false;
            }
            if (!json_parse_servers_array(&cur, cfg)) goto bad_val;
            cfg->has_servers_array = true;
        } else if (strcmp(key, "mode") == 0) {
            char mode[32] = {};
            if (!json_parse_string(&cur, mode, sizeof(mode)) ||
                !parse_mode_string(mode, &cfg->enable_tcp, &cfg->enable_udp)) {
                goto bad_val;
            }
        } else {
            if (!json_skip_value(&cur, 0)) goto bad_val;
        }

        json_skip_ws(&cur);
        if (cur.p >= cur.end) {
            LOG_E("Unexpected end of JSON in '%s'", path);
            free(buf);
            return false;
        }
        if (*cur.p == '}') {
            cur.p++;
            break;
        }
        if (*cur.p != ',') {
            LOG_E("Expected ',' or '}' in '%s'", path);
            free(buf);
            return false;
        }
        cur.p++;
        continue;

bad_val:
        LOG_E("Invalid value for key '%s' in '%s'", key, path);
        free(buf);
        return false;
    }

    free(buf);
    return true;
}

bool ss_config_finalize(ss_config_t *cfg) {
    if (cfg == nullptr) {
        return false;
    }

    /* Single-port mode: synthesize one server entry from top-level fields */
    if (cfg->num_servers == 0) {
        if (cfg->password[0] == '\0') {
            LOG_E("Password/PSK is required (use -k <password> or configure port_password / servers)");
            return false;
        }
        ss_server_cfg_t *s = config_append_server(cfg);
        if (s == nullptr) {
            return false;
        }
        s->server_port = cfg->server_port;
        snprintf(s->password, sizeof(s->password), "%s", cfg->password);
    }

    /* Inherit unset per-port fields from top-level defaults (order-independent) */
    for (size_t i = 0; i < cfg->num_servers; i++) {
        ss_server_cfg_t *s = &cfg->servers[i];
        if (!s->has_server)    snprintf(s->server, sizeof(s->server), "%s", cfg->server);
        if (!s->has_method)    snprintf(s->method, sizeof(s->method), "%s", cfg->method);
        if (!s->has_timeout)   s->timeout = cfg->timeout;
        if (!s->has_max_conns) s->max_conns = cfg->max_conns;
        if (!s->has_mode) {
            s->enable_tcp = cfg->enable_tcp;
            s->enable_udp = cfg->enable_udp;
        }

        if (s->password[0] == '\0') {
            LOG_E("Server entry #%zu (port %u) is missing password/PSK", i, (unsigned)s->server_port);
            return false;
        }
        if (ss_cipher_find(s->method) == nullptr) {
            LOG_E("Server entry #%zu (port %u) has unsupported cipher method: '%s'",
                  i, (unsigned)s->server_port, s->method);
            return false;
        }
    }

    /* Reject duplicate (server, server_port) entries when port != 0 */
    for (size_t i = 0; i < cfg->num_servers; i++) {
        if (cfg->servers[i].server_port == 0) {
            continue;
        }
        for (size_t j = i + 1; j < cfg->num_servers; j++) {
            if (cfg->servers[i].server_port == cfg->servers[j].server_port &&
                strcmp(cfg->servers[i].server, cfg->servers[j].server) == 0) {
                LOG_E("Duplicate listener [%s]:%u in configuration",
                      cfg->servers[i].server, (unsigned)cfg->servers[i].server_port);
                return false;
            }
        }
    }

    return true;
}

ss_cfg_status_t ss_config_parse_args(ss_config_t *cfg, int argc, char **argv) {
    ss_config_init_defaults(cfg);

    const char *cfg_path = nullptr;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-h") == 0) {
            ss_config_print_usage(argv[0]);
            return SS_CFG_HELP;
        }
        if (strcmp(argv[i], "-c") == 0 && i + 1 < argc) {
            cfg_path = argv[++i];
        }
    }

    if (cfg_path != nullptr && !ss_config_load_json_file(cfg, cfg_path)) {
        ss_config_clear(cfg);
        return SS_CFG_ERR;
    }

    optind = 1;
    int opt = 0;
    while ((opt = getopt(argc, argv, "c:s:p:k:m:t:uU6vh")) != -1) {
        switch (opt) {
        case 'c':
            break;
        case 's':
            snprintf(cfg->server, sizeof(cfg->server), "%s", optarg);
            break;
        case 'p': {
            char *end = nullptr;
            long port = strtol(optarg, &end, 10);
            if (end == nullptr || *end != '\0' || port < 0 || port > 65'535) {
                LOG_E("Invalid port: %s", optarg);
                ss_config_clear(cfg);
                return SS_CFG_ERR;
            }
            cfg->server_port = (uint16_t)port;
            break;
        }
        case 'k':
            snprintf(cfg->password, sizeof(cfg->password), "%s", optarg);
            break;
        case 'm':
            snprintf(cfg->method, sizeof(cfg->method), "%s", optarg);
            break;
        case 't': {
            char *end = nullptr;
            long t = strtol(optarg, &end, 10);
            if (end == nullptr || *end != '\0' || t <= 0 || t > 86'400) {
                LOG_E("Invalid timeout: %s", optarg);
                ss_config_clear(cfg);
                return SS_CFG_ERR;
            }
            cfg->timeout = (int)t;
            break;
        }
        case 'u':
            cfg->enable_tcp = true;
            cfg->enable_udp = true;
            break;
        case 'U':
            cfg->enable_tcp = false;
            cfg->enable_udp = true;
            break;
        case '6':
            cfg->ipv6_first = true;
            break;
        case 'v':
            cfg->verbose = true;
            break;
        case 'h':
            ss_config_print_usage(argv[0]);
            ss_config_clear(cfg);
            return SS_CFG_HELP;
        default:
            ss_config_print_usage(argv[0]);
            ss_config_clear(cfg);
            return SS_CFG_ERR;
        }
    }

    if (!ss_config_finalize(cfg)) {
        ss_config_print_usage(argv[0]);
        ss_config_clear(cfg);
        return SS_CFG_ERR;
    }

    return SS_CFG_OK;
}
