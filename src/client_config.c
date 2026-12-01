#include "client_config.h"
#include "crypto.h"
#include "log.h"

#include <ctype.h>
#include <errno.h>
#include <openssl/crypto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

void ss_client_cfg_init_defaults(ss_client_cfg_t *cfg) {
    *cfg = (ss_client_cfg_t){
        .action = SS_CLIENT_ACTION_RUN,
        .server_port = 8388,
        .method = "2022-blake3-aes-256-gcm",
        .local_addr = "127.0.0.1",
        .local_port = 1080,
        .http_port = 0,
        .timeout = 300,
        .enable_udp = false,
        .ipv6_first = false,
        .dns_workers = 4,
        .max_conns = 4'096,
        .verbose = false,
        .sys_proxy = false,
        .proxy_socks_only = false,
        .proxy_service = "auto",
        .proxy_backend = SS_PROXY_BACKEND_AUTO,
    };
}

void ss_client_cfg_clear(ss_client_cfg_t *cfg) {
    if (cfg == nullptr) {
        return;
    }
    OPENSSL_cleanse(cfg->password, sizeof(cfg->password));
}

void ss_client_cfg_to_sysproxy(const ss_client_cfg_t *cfg, uint16_t bound_socks_port,
                               uint16_t bound_http_port, ss_sysproxy_cfg_t *out) {
    *out = (ss_sysproxy_cfg_t){};
    snprintf(out->host, sizeof(out->host), "%s", cfg->local_addr);
    out->socks_port = bound_socks_port != 0 ? bound_socks_port : cfg->local_port;
    out->http_port = bound_http_port != 0 ? bound_http_port
                   : (cfg->http_port != 0 ? cfg->http_port : out->socks_port);
    out->socks_only = cfg->proxy_socks_only;
    snprintf(out->service, sizeof(out->service), "%s", cfg->proxy_service);
    out->backend = cfg->proxy_backend;
}

void ss_client_cfg_print_usage(const char *prog) {
    fprintf(stderr,
            "Usage: %s [options]\n"
            "\n"
            "Shadowsocks C23 CLI Client (SOCKS5 + HTTP/HTTPS CONNECT + macOS/Debian 13 Wi-Fi Proxy)\n"
            "\n"
            "Connection Options:\n"
            "  -c <file>                  Path to client JSON config file\n"
            "  -s <host>                  Remote ss-server address (IPv4, IPv6, or domain)\n"
            "  -p <port>                  Remote ss-server port (default: 8388)\n"
            "  -k <password>              Base64 PSK (SIP022) or password (AEAD-2017)\n"
            "  -m <method>                Cipher method (default: 2022-blake3-aes-256-gcm)\n"
            "                             SIP022:    2022-blake3-aes-128-gcm, 2022-blake3-aes-256-gcm,\n"
            "                                        2022-blake3-chacha20-poly1305\n"
            "                             AEAD-2017: aes-128-gcm, aes-192-gcm, aes-256-gcm,\n"
            "                                        chacha20-ietf-poly1305\n"
            "\n"
            "Local Proxy Options:\n"
            "  -b <addr>                  Local listen address (default: 127.0.0.1; supports ::1 / ::)\n"
            "  -l <port>                  Local SOCKS5 + HTTP/HTTPS proxy port (default: 1080)\n"
            "  --http-port <port>         Optional dedicated HTTP/HTTPS proxy port (default: share -l)\n"
            "  -u                         Enable SOCKS5 UDP ASSOCIATE relay alongside TCP\n"
            "  -t <seconds>               Idle connection timeout in seconds (default: 300)\n"
            "  -6                         Prefer IPv6 (AAAA) when resolving remote server domain\n"
            "  -v                         Enable verbose (DEBUG) logging\n"
            "\n"
            "System / Wi-Fi Network Proxy Options (macOS & Debian 13):\n"
            "  -P, --sys-proxy            Enable macOS (Wi-Fi) / Debian 13 network proxy on start,\n"
            "                             and automatically disable it on exit (Ctrl+C / SIGTERM)\n"
            "  --no-sys-proxy             Force-disable system proxy (overrides \"sys_proxy\": true in JSON)\n"
            "  --proxy-service <name>     Target service/Wi-Fi name (macOS: e.g. \"Wi-Fi\", \"Ethernet\";\n"
            "                             Debian 13: NetworkManager Wi-Fi connection name; default: auto)\n"
            "  --proxy-socks-only         Only configure SOCKS5 in system proxy (skip HTTP/HTTPS)\n"
            "  --proxy-backend <backend>  Force backend: auto | macos | gnome | kde | nm | env\n"
            "\n"
            "Standalone Proxy Control Commands (no -s/-k required):\n"
            "  --sys-proxy-on             Enable macOS (Wi-Fi) / Debian 13 network proxy and exit\n"
            "  --sys-proxy-off            Disable macOS (Wi-Fi) / Debian 13 network proxy and exit\n"
            "  --sys-proxy-status         Print current macOS (Wi-Fi) / Debian 13 proxy status and exit\n"
            "  --print-env                Print shell export commands for eval \"$(%s --print-env)\"\n"
            "  -h, --help                 Show this help message\n",
            prog != nullptr ? prog : "ss-local",
            prog != nullptr ? prog : "ss-local");
}

/* ---- Lightweight JSON parser ---- */

typedef struct {
    const char *p;
    const char *end;
} cjson_cursor_t;

static void cjson_skip_ws(cjson_cursor_t *c) {
    while (c->p < c->end && (*c->p == ' ' || *c->p == '\t' || *c->p == '\r' || *c->p == '\n')) {
        c->p++;
    }
}

[[nodiscard]] static bool cjson_parse_string(cjson_cursor_t *c, char *out, size_t out_cap) {
    cjson_skip_ws(c);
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
            if (c->p >= c->end) return false;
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
        if (out != nullptr && out_cap > 0 && n + 1 < out_cap) {
            out[n++] = ch;
        }
    }
    return false;
}

[[nodiscard]] static bool cjson_parse_int64(cjson_cursor_t *c, int64_t *out) {
    cjson_skip_ws(c);
    if (c->p >= c->end) return false;
    const char *start = c->p;
    if (*c->p == '-') c->p++;
    if (c->p >= c->end || !isdigit((unsigned char)*c->p)) return false;
    while (c->p < c->end && isdigit((unsigned char)*c->p)) c->p++;

    char buf[32] = {};
    size_t len = (size_t)(c->p - start);
    if (len >= sizeof(buf)) return false;
    memcpy(buf, start, len);
    char *ep = nullptr;
    errno = 0;
    long long v = strtoll(buf, &ep, 10);
    if (errno != 0 || ep == buf) return false;
    *out = (int64_t)v;
    return true;
}

[[nodiscard]] static bool cjson_parse_bool(cjson_cursor_t *c, bool *out) {
    cjson_skip_ws(c);
    if ((size_t)(c->end - c->p) >= 4 && memcmp(c->p, "true", 4) == 0) {
        c->p += 4;
        *out = true;
        return true;
    }
    if ((size_t)(c->end - c->p) >= 5 && memcmp(c->p, "false", 5) == 0) {
        c->p += 5;
        *out = false;
        return true;
    }
    return false;
}

[[nodiscard]] static bool cjson_skip_value(cjson_cursor_t *c, int depth);

[[nodiscard]] static bool cjson_skip_value(cjson_cursor_t *c, int depth) {
    if (depth > 32) return false;
    cjson_skip_ws(c);
    if (c->p >= c->end) return false;

    if (*c->p == '"') {
        return cjson_parse_string(c, nullptr, 0);
    }
    if (*c->p == '{') {
        c->p++;
        cjson_skip_ws(c);
        if (c->p < c->end && *c->p == '}') {
            c->p++;
            return true;
        }
        for (;;) {
            if (!cjson_parse_string(c, nullptr, 0)) return false;
            cjson_skip_ws(c);
            if (c->p >= c->end || *c->p != ':') return false;
            c->p++;
            if (!cjson_skip_value(c, depth + 1)) return false;
            cjson_skip_ws(c);
            if (c->p >= c->end) return false;
            if (*c->p == ',') { c->p++; continue; }
            if (*c->p == '}') { c->p++; return true; }
            return false;
        }
    }
    if (*c->p == '[') {
        c->p++;
        cjson_skip_ws(c);
        if (c->p < c->end && *c->p == ']') {
            c->p++;
            return true;
        }
        for (;;) {
            if (!cjson_skip_value(c, depth + 1)) return false;
            cjson_skip_ws(c);
            if (c->p >= c->end) return false;
            if (*c->p == ',') { c->p++; continue; }
            if (*c->p == ']') { c->p++; return true; }
            return false;
        }
    }
    if ((size_t)(c->end - c->p) >= 4 && memcmp(c->p, "null", 4) == 0) {
        c->p += 4;
        return true;
    }
    bool b = false;
    if (cjson_parse_bool(c, &b)) return true;

    const char *start = c->p;
    if (*c->p == '-') c->p++;
    if (c->p >= c->end || !isdigit((unsigned char)*c->p)) return false;
    while (c->p < c->end && (isdigit((unsigned char)*c->p) ||
                             *c->p == '.' || *c->p == 'e' || *c->p == 'E' ||
                             *c->p == '+' || *c->p == '-')) {
        c->p++;
    }
    return c->p > start;
}

bool ss_client_cfg_load_json(ss_client_cfg_t *cfg, const char *path) {
    if (cfg == nullptr || path == nullptr) {
        return false;
    }
    FILE *fp = fopen(path, "rb");
    if (fp == nullptr) {
        LOG_E("Failed to open client config '%s': %s", path, strerror(errno));
        return false;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return false;
    }
    long fsize = ftell(fp);
    if (fsize < 0 || fsize > 1'048'576) {
        LOG_E("Invalid config file size for '%s'", path);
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

    cjson_cursor_t c = { .p = buf, .end = buf + nread };
    cjson_skip_ws(&c);
    if (c.p >= c.end || *c.p != '{') {
        LOG_E("Config '%s': expected JSON object", path);
        free(buf);
        return false;
    }
    c.p++;
    cjson_skip_ws(&c);

    bool ok = true;
    if (c.p < c.end && *c.p == '}') {
        c.p++;
        free(buf);
        return true;
    }

    while (ok && c.p < c.end) {
        char key[64] = {};
        if (!cjson_parse_string(&c, key, sizeof(key))) {
            ok = false;
            break;
        }
        cjson_skip_ws(&c);
        if (c.p >= c.end || *c.p != ':') {
            ok = false;
            break;
        }
        c.p++;

        if (strcmp(key, "server") == 0) {
            ok = cjson_parse_string(&c, cfg->server, sizeof(cfg->server));
        } else if (strcmp(key, "server_port") == 0) {
            int64_t v = 0;
            ok = cjson_parse_int64(&c, &v) && v >= 1 && v <= 65535;
            if (ok) cfg->server_port = (uint16_t)v;
        } else if (strcmp(key, "password") == 0) {
            ok = cjson_parse_string(&c, cfg->password, sizeof(cfg->password));
        } else if (strcmp(key, "method") == 0) {
            ok = cjson_parse_string(&c, cfg->method, sizeof(cfg->method));
        } else if (strcmp(key, "local_address") == 0 || strcmp(key, "local_addr") == 0) {
            ok = cjson_parse_string(&c, cfg->local_addr, sizeof(cfg->local_addr));
        } else if (strcmp(key, "local_port") == 0) {
            int64_t v = 0;
            ok = cjson_parse_int64(&c, &v) && v >= 1 && v <= 65535;
            if (ok) cfg->local_port = (uint16_t)v;
        } else if (strcmp(key, "http_port") == 0) {
            int64_t v = 0;
            ok = cjson_parse_int64(&c, &v) && v >= 0 && v <= 65535;
            if (ok) cfg->http_port = (uint16_t)v;
        } else if (strcmp(key, "timeout") == 0) {
            int64_t v = 0;
            ok = cjson_parse_int64(&c, &v) && v >= 1 && v <= 86400;
            if (ok) cfg->timeout = (int)v;
        } else if (strcmp(key, "mode") == 0) {
            char mode[32] = {};
            ok = cjson_parse_string(&c, mode, sizeof(mode));
            if (ok) {
                if (strcmp(mode, "tcp_and_udp") == 0) {
                    cfg->enable_udp = true;
                } else if (strcmp(mode, "tcp_only") == 0) {
                    cfg->enable_udp = false;
                } else {
                    LOG_E("Config '%s': invalid client mode '%s' (use tcp_only or tcp_and_udp)", path, mode);
                    ok = false;
                }
            }
        } else if (strcmp(key, "ipv6_first") == 0) {
            ok = cjson_parse_bool(&c, &cfg->ipv6_first);
        } else if (strcmp(key, "dns_workers") == 0) {
            int64_t v = 0;
            ok = cjson_parse_int64(&c, &v) && v >= 1 && v <= 64;
            if (ok) cfg->dns_workers = (int)v;
        } else if (strcmp(key, "max_conns") == 0) {
            int64_t v = 0;
            ok = cjson_parse_int64(&c, &v) && v >= 1 && v <= 100'000;
            if (ok) cfg->max_conns = (size_t)v;
        } else if (strcmp(key, "sys_proxy") == 0) {
            ok = cjson_parse_bool(&c, &cfg->sys_proxy);
        } else if (strcmp(key, "proxy_socks_only") == 0) {
            ok = cjson_parse_bool(&c, &cfg->proxy_socks_only);
        } else if (strcmp(key, "proxy_service") == 0) {
            ok = cjson_parse_string(&c, cfg->proxy_service, sizeof(cfg->proxy_service));
        } else if (strcmp(key, "proxy_backend") == 0) {
            char bname[32] = {};
            ok = cjson_parse_string(&c, bname, sizeof(bname)) &&
                 ss_sysproxy_parse_backend(bname, &cfg->proxy_backend);
        } else {
            ok = cjson_skip_value(&c, 0);
        }

        if (!ok) {
            LOG_E("Config '%s': invalid value for key '%s'", path, key);
            break;
        }

        cjson_skip_ws(&c);
        if (c.p >= c.end) {
            ok = false;
            break;
        }
        if (*c.p == ',') {
            c.p++;
            continue;
        }
        if (*c.p == '}') {
            c.p++;
            break;
        }
        ok = false;
        break;
    }

    if (ok) {
        cjson_skip_ws(&c);
        if (c.p != c.end) {
            LOG_E("Config '%s': unexpected trailing content", path);
            ok = false;
        }
    }

    OPENSSL_cleanse(buf, nread);
    free(buf);
    return ok;
}

[[nodiscard]] static bool parse_port_str(const char *s, bool allow_zero, uint16_t *out) {
    if (s == nullptr || s[0] == '\0') return false;
    char *ep = nullptr;
    errno = 0;
    long v = strtol(s, &ep, 10);
    if (errno != 0 || ep == s || *ep != '\0') return false;
    if (v < (allow_zero ? 0 : 1) || v > 65535) return false;
    *out = (uint16_t)v;
    return true;
}

ss_cfg_status_t ss_client_cfg_parse_args(ss_client_cfg_t *cfg, int argc, char **argv) {
    ss_client_cfg_init_defaults(cfg);

    /* First pass: locate -c <config> and -h/--help so CLI flags override JSON cleanly */
    const char *config_path = nullptr;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            ss_client_cfg_print_usage(argv[0]);
            return SS_CFG_HELP;
        }
        if (strcmp(argv[i], "-c") == 0 || strcmp(argv[i], "--config") == 0) {
            if (i + 1 >= argc) {
                LOG_E("Option '%s' requires a file path", argv[i]);
                return SS_CFG_ERR;
            }
            config_path = argv[++i];
        }
    }

    if (config_path != nullptr && !ss_client_cfg_load_json(cfg, config_path)) {
        return SS_CFG_ERR;
    }

    /* Second pass: apply CLI flags over defaults / JSON */
    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        if (strcmp(arg, "-c") == 0 || strcmp(arg, "--config") == 0) {
            i++;
        } else if (strcmp(arg, "-s") == 0 || strcmp(arg, "--server") == 0) {
            if (i + 1 >= argc) { LOG_E("Option '%s' requires a value", arg); return SS_CFG_ERR; }
            snprintf(cfg->server, sizeof(cfg->server), "%s", argv[++i]);
        } else if (strcmp(arg, "-p") == 0 || strcmp(arg, "--server-port") == 0) {
            if (i + 1 >= argc || !parse_port_str(argv[++i], false, &cfg->server_port)) {
                LOG_E("Invalid remote server port");
                return SS_CFG_ERR;
            }
        } else if (strcmp(arg, "-k") == 0 || strcmp(arg, "--password") == 0) {
            if (i + 1 >= argc) { LOG_E("Option '%s' requires a value", arg); return SS_CFG_ERR; }
            snprintf(cfg->password, sizeof(cfg->password), "%s", argv[++i]);
        } else if (strcmp(arg, "-m") == 0 || strcmp(arg, "--method") == 0) {
            if (i + 1 >= argc) { LOG_E("Option '%s' requires a value", arg); return SS_CFG_ERR; }
            snprintf(cfg->method, sizeof(cfg->method), "%s", argv[++i]);
        } else if (strcmp(arg, "-b") == 0 || strcmp(arg, "--local-addr") == 0) {
            if (i + 1 >= argc) { LOG_E("Option '%s' requires a value", arg); return SS_CFG_ERR; }
            snprintf(cfg->local_addr, sizeof(cfg->local_addr), "%s", argv[++i]);
        } else if (strcmp(arg, "-l") == 0 || strcmp(arg, "--local-port") == 0) {
            if (i + 1 >= argc || !parse_port_str(argv[++i], false, &cfg->local_port)) {
                LOG_E("Invalid local proxy port");
                return SS_CFG_ERR;
            }
        } else if (strcmp(arg, "--http-port") == 0) {
            if (i + 1 >= argc || !parse_port_str(argv[++i], true, &cfg->http_port)) {
                LOG_E("Invalid HTTP proxy port");
                return SS_CFG_ERR;
            }
        } else if (strcmp(arg, "-t") == 0 || strcmp(arg, "--timeout") == 0) {
            if (i + 1 >= argc) { LOG_E("Option '%s' requires a value", arg); return SS_CFG_ERR; }
            char *ep = nullptr;
            long v = strtol(argv[++i], &ep, 10);
            if (ep == nullptr || *ep != '\0' || v < 1 || v > 86400) {
                LOG_E("Invalid timeout value");
                return SS_CFG_ERR;
            }
            cfg->timeout = (int)v;
        } else if (strcmp(arg, "-u") == 0 || strcmp(arg, "--udp") == 0) {
            cfg->enable_udp = true;
        } else if (strcmp(arg, "-6") == 0 || strcmp(arg, "--ipv6-first") == 0) {
            cfg->ipv6_first = true;
        } else if (strcmp(arg, "-v") == 0 || strcmp(arg, "--verbose") == 0) {
            cfg->verbose = true;
        } else if (strcmp(arg, "-P") == 0 || strcmp(arg, "--sys-proxy") == 0) {
            cfg->sys_proxy = true;
        } else if (strcmp(arg, "--no-sys-proxy") == 0) {
            cfg->sys_proxy = false;
        } else if (strcmp(arg, "--proxy-service") == 0) {
            if (i + 1 >= argc) { LOG_E("Option '--proxy-service' requires a value"); return SS_CFG_ERR; }
            snprintf(cfg->proxy_service, sizeof(cfg->proxy_service), "%s", argv[++i]);
        } else if (strcmp(arg, "--proxy-socks-only") == 0) {
            cfg->proxy_socks_only = true;
        } else if (strcmp(arg, "--proxy-backend") == 0) {
            if (i + 1 >= argc || !ss_sysproxy_parse_backend(argv[++i], &cfg->proxy_backend)) {
                LOG_E("Invalid --proxy-backend (expected: auto, macos, gnome, kde, nm, env)");
                return SS_CFG_ERR;
            }
        } else if (strcmp(arg, "--sys-proxy-on") == 0) {
            cfg->action = SS_CLIENT_ACTION_PROXY_ON;
        } else if (strcmp(arg, "--sys-proxy-off") == 0) {
            cfg->action = SS_CLIENT_ACTION_PROXY_OFF;
        } else if (strcmp(arg, "--sys-proxy-status") == 0) {
            cfg->action = SS_CLIENT_ACTION_PROXY_STATUS;
        } else if (strcmp(arg, "--print-env") == 0) {
            cfg->action = SS_CLIENT_ACTION_PRINT_ENV;
        } else {
            LOG_E("Unknown option '%s' (run with -h for help)", arg);
            return SS_CFG_ERR;
        }
    }

    if (cfg->action != SS_CLIENT_ACTION_RUN) {
        return SS_CFG_OK;
    }

    if (cfg->server[0] == '\0') {
        LOG_E("Missing remote server address (-s <host> or \"server\" in JSON config)");
        return SS_CFG_ERR;
    }
    if (cfg->password[0] == '\0') {
        LOG_E("Missing password / Base64 PSK (-k <password> or \"password\" in JSON config)");
        return SS_CFG_ERR;
    }
    if (ss_cipher_find(cfg->method) == nullptr) {
        LOG_E("Unsupported cipher method '%s'", cfg->method);
        return SS_CFG_ERR;
    }

    return SS_CFG_OK;
}
