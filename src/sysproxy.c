#include "sysproxy.h"
#include "log.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static void format_url_host(const char *host, char *out, size_t out_cap) {
    if (strchr(host, ':') != nullptr && host[0] != '[') {
        snprintf(out, out_cap, "[%s]", host);
    } else {
        snprintf(out, out_cap, "%s", host);
    }
}

void ss_sysproxy_normalize_host(const char *bind_addr, char *out, size_t out_cap) {
    if (out == nullptr || out_cap == 0) {
        return;
    }
    if (bind_addr == nullptr || bind_addr[0] == '\0' ||
        strcmp(bind_addr, "0.0.0.0") == 0 ||
        strcmp(bind_addr, "::") == 0 ||
        strcmp(bind_addr, "[::]") == 0) {
        snprintf(out, out_cap, "127.0.0.1");
        return;
    }
    /* Strip brackets if user passed [::1] */
    size_t len = strlen(bind_addr);
    if (len >= 2 && bind_addr[0] == '[' && bind_addr[len - 1] == ']') {
        size_t inner = len - 2;
        if (inner >= out_cap) {
            inner = out_cap - 1;
        }
        memcpy(out, bind_addr + 1, inner);
        out[inner] = '\0';
        return;
    }
    snprintf(out, out_cap, "%s", bind_addr);
}

bool ss_sysproxy_parse_backend(const char *name, ss_sysproxy_backend_t *out) {
    if (name == nullptr || out == nullptr) {
        return false;
    }
    if (strcasecmp(name, "auto") == 0) {
        *out = SS_PROXY_BACKEND_AUTO;
        return true;
    }
    if (strcasecmp(name, "macos") == 0) {
        *out = SS_PROXY_BACKEND_MACOS;
        return true;
    }
    if (strcasecmp(name, "gnome") == 0) {
        *out = SS_PROXY_BACKEND_GNOME;
        return true;
    }
    if (strcasecmp(name, "kde") == 0) {
        *out = SS_PROXY_BACKEND_KDE;
        return true;
    }
    if (strcasecmp(name, "nm") == 0 || strcasecmp(name, "networkmanager") == 0) {
        *out = SS_PROXY_BACKEND_NM;
        return true;
    }
    if (strcasecmp(name, "env") == 0) {
        *out = SS_PROXY_BACKEND_ENV;
        return true;
    }
    return false;
}

const char *ss_sysproxy_backend_name(ss_sysproxy_backend_t backend) {
    switch (backend) {
    case SS_PROXY_BACKEND_AUTO:  return "auto";
    case SS_PROXY_BACKEND_MACOS: return "macOS (networksetup)";
    case SS_PROXY_BACKEND_GNOME: return "Debian/GNOME (gsettings)";
    case SS_PROXY_BACKEND_KDE:   return "Debian/KDE (kwriteconfig)";
    case SS_PROXY_BACKEND_NM:    return "Debian/NetworkManager (nmcli)";
    case SS_PROXY_BACKEND_ENV:   return "Shell env file";
    default:                     return "unknown";
    }
}

/* ---- Safe subprocess execution (fork + execvp, zero shell interpolation) ---- */

[[maybe_unused, nodiscard]] static bool cmd_exists(const char *prog) {
    if (prog == nullptr || prog[0] == '\0') {
        return false;
    }
    if (strchr(prog, '/') != nullptr) {
        return access(prog, X_OK) == 0;
    }
    const char *path_env = getenv("PATH");
    if (path_env == nullptr) {
        path_env = "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";
    }
    size_t prog_len = strlen(prog);
    const char *p = path_env;
    while (*p != '\0') {
        const char *colon = strchr(p, ':');
        size_t dir_len = (colon != nullptr) ? (size_t)(colon - p) : strlen(p);
        if (dir_len > 0 && dir_len + 1 + prog_len < 1024) {
            char full[1024] = {};
            memcpy(full, p, dir_len);
            full[dir_len] = '/';
            memcpy(full + dir_len + 1, prog, prog_len + 1);
            if (access(full, X_OK) == 0) {
                return true;
            }
        }
        if (colon == nullptr) {
            break;
        }
        p = colon + 1;
    }
    return false;
}

[[nodiscard]] static bool run_cmd(const char *const argv[],
                                  char *out_buf, size_t out_cap,
                                  int *exit_code_out) {
    if (out_buf != nullptr && out_cap > 0) {
        out_buf[0] = '\0';
    }
    if (exit_code_out != nullptr) {
        *exit_code_out = -1;
    }

    int pipefd[2] = { -1, -1 };
    if (out_buf != nullptr && out_cap > 0) {
        if (pipe(pipefd) != 0) {
            return false;
        }
    }

    pid_t pid = fork();
    if (pid < 0) {
        if (pipefd[0] >= 0) close(pipefd[0]);
        if (pipefd[1] >= 0) close(pipefd[1]);
        return false;
    }

    if (pid == 0) {
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            (void)dup2(devnull, STDIN_FILENO);
            if (pipefd[1] >= 0) {
                (void)dup2(pipefd[1], STDOUT_FILENO);
                (void)dup2(pipefd[1], STDERR_FILENO);
            } else {
                (void)dup2(devnull, STDOUT_FILENO);
                (void)dup2(devnull, STDERR_FILENO);
            }
            if (devnull > 2) {
                close(devnull);
            }
        }
        if (pipefd[0] >= 0) close(pipefd[0]);
        if (pipefd[1] >= 0) close(pipefd[1]);

        execvp(argv[0], (char *const *)argv);
        _exit(127);
    }

    if (pipefd[1] >= 0) {
        close(pipefd[1]);
    }

    if (pipefd[0] >= 0) {
        size_t total = 0;
        while (total + 1 < out_cap) {
            ssize_t n = read(pipefd[0], out_buf + total, out_cap - 1 - total);
            if (n > 0) {
                total += (size_t)n;
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else {
                break;
            }
        }
        /* Drain any remaining bytes so child doesn't block on SIGPIPE */
        char drain[256];
        while (read(pipefd[0], drain, sizeof(drain)) > 0) {
        }
        out_buf[total] = '\0';
        close(pipefd[0]);
    }

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            return false;
        }
    }

    if (WIFEXITED(status)) {
        int code = WEXITSTATUS(status);
        if (exit_code_out != nullptr) {
            *exit_code_out = code;
        }
        return code == 0;
    }
    return false;
}

static void trim_trailing_ws(char *s) {
    size_t len = strlen(s);
    while (len > 0 && (s[len - 1] == '\n' || s[len - 1] == '\r' ||
                       s[len - 1] == ' '  || s[len - 1] == '\t')) {
        s[--len] = '\0';
    }
}

static bool write_proxy_env_file(const char *host, uint16_t socks_port,
                                 uint16_t http_port, bool socks_only,
                                 char *path_out, size_t path_cap) {
    const char *home = getenv("HOME");
    if (home == nullptr || home[0] == '\0') {
        return false;
    }

    char dir1[512] = {};
    char dir2[512] = {};
    if (snprintf(dir1, sizeof(dir1), "%s/.config", home) >= (int)sizeof(dir1) ||
        snprintf(dir2, sizeof(dir2), "%s/.config/shadowsocks-c", home) >= (int)sizeof(dir2) ||
        snprintf(path_out, path_cap, "%s/proxy.env", dir2) >= (int)path_cap) {
        return false;
    }

    (void)mkdir(dir1, 0700);
    (void)mkdir(dir2, 0700);

    FILE *fp = fopen(path_out, "w");
    if (fp == nullptr) {
        return false;
    }

    char url_host[264] = {};
    format_url_host(host, url_host, sizeof(url_host));

    fprintf(fp, "# Generated by ss-local (shadowsocks-c)\n");
    if (!socks_only) {
        fprintf(fp, "export http_proxy=\"http://%s:%u\"\n", url_host, (unsigned)http_port);
        fprintf(fp, "export https_proxy=\"http://%s:%u\"\n", url_host, (unsigned)http_port);
        fprintf(fp, "export HTTP_PROXY=\"http://%s:%u\"\n", url_host, (unsigned)http_port);
        fprintf(fp, "export HTTPS_PROXY=\"http://%s:%u\"\n", url_host, (unsigned)http_port);
    } else {
        fprintf(fp, "export http_proxy=\"socks5h://%s:%u\"\n", url_host, (unsigned)socks_port);
        fprintf(fp, "export https_proxy=\"socks5h://%s:%u\"\n", url_host, (unsigned)socks_port);
        fprintf(fp, "export HTTP_PROXY=\"socks5h://%s:%u\"\n", url_host, (unsigned)socks_port);
        fprintf(fp, "export HTTPS_PROXY=\"socks5h://%s:%u\"\n", url_host, (unsigned)socks_port);
    }
    fprintf(fp, "export all_proxy=\"socks5h://%s:%u\"\n", url_host, (unsigned)socks_port);
    fprintf(fp, "export ALL_PROXY=\"socks5h://%s:%u\"\n", url_host, (unsigned)socks_port);
    fprintf(fp, "export no_proxy=\"localhost,127.0.0.1,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,.local\"\n");
    fprintf(fp, "export NO_PROXY=\"localhost,127.0.0.1,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,.local\"\n");
    fclose(fp);
    (void)chmod(path_out, 0600);
    return true;
}

static void remove_proxy_env_file(const char *path) {
    if (path != nullptr && path[0] != '\0') {
        (void)unlink(path);
        return;
    }
    const char *home = getenv("HOME");
    if (home != nullptr && home[0] != '\0') {
        char p[512] = {};
        if (snprintf(p, sizeof(p), "%s/.config/shadowsocks-c/proxy.env", home) < (int)sizeof(p)) {
            (void)unlink(p);
        }
    }
}

void ss_sysproxy_print_env(const ss_sysproxy_cfg_t *cfg) {
    char host[256] = {};
    char url_host[264] = {};
    ss_sysproxy_normalize_host(cfg->host, host, sizeof(host));
    format_url_host(host, url_host, sizeof(url_host));

    uint16_t socks_port = cfg->socks_port != 0 ? cfg->socks_port : 1080;
    uint16_t http_port = cfg->http_port != 0 ? cfg->http_port : socks_port;

    if (!cfg->socks_only) {
        printf("export http_proxy=\"http://%s:%u\"\n", url_host, (unsigned)http_port);
        printf("export https_proxy=\"http://%s:%u\"\n", url_host, (unsigned)http_port);
        printf("export HTTP_PROXY=\"http://%s:%u\"\n", url_host, (unsigned)http_port);
        printf("export HTTPS_PROXY=\"http://%s:%u\"\n", url_host, (unsigned)http_port);
    } else {
        printf("export http_proxy=\"socks5h://%s:%u\"\n", url_host, (unsigned)socks_port);
        printf("export https_proxy=\"socks5h://%s:%u\"\n", url_host, (unsigned)socks_port);
        printf("export HTTP_PROXY=\"socks5h://%s:%u\"\n", url_host, (unsigned)socks_port);
        printf("export HTTPS_PROXY=\"socks5h://%s:%u\"\n", url_host, (unsigned)socks_port);
    }
    printf("export all_proxy=\"socks5h://%s:%u\"\n", url_host, (unsigned)socks_port);
    printf("export ALL_PROXY=\"socks5h://%s:%u\"\n", url_host, (unsigned)socks_port);
    printf("export no_proxy=\"localhost,127.0.0.1,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,.local\"\n");
    printf("export NO_PROXY=\"localhost,127.0.0.1,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,.local\"\n");
}

/* ============================================================================
 * macOS implementation (Wi-Fi / networksetup)
 * ============================================================================ */
#if defined(__APPLE__)

static const char *macos_networksetup_bin(void) {
    return (access("/usr/sbin/networksetup", X_OK) == 0)
        ? "/usr/sbin/networksetup"
        : "networksetup";
}

static void macos_resolve_service(const char *requested, char *out, size_t out_cap) {
    if (requested != nullptr && requested[0] != '\0' && strcasecmp(requested, "auto") != 0) {
        snprintf(out, out_cap, "%s", requested);
        return;
    }

    const char *ns = macos_networksetup_bin();
    const char *argv[] = { ns, "-listallnetworkservices", nullptr };
    char buf[4096] = {};
    int rc = -1;
    if (run_cmd(argv, buf, sizeof(buf), &rc) && rc == 0 &&
        strstr(buf, "asterisk") != nullptr) {
        char first_enabled[128] = {};
        char wifi_match[128] = {};
        bool first_line = true;
        char *saveptr = nullptr;
        for (char *line = strtok_r(buf, "\n", &saveptr);
             line != nullptr;
             line = strtok_r(nullptr, "\n", &saveptr)) {
            trim_trailing_ws(line);
            if (first_line) {
                first_line = false;
                continue;
            }
            if (line[0] == '\0' || line[0] == '*') {
                continue;
            }
            if (strcmp(line, "Wi-Fi") == 0 || strcmp(line, "AirPort") == 0) {
                snprintf(out, out_cap, "%s", line);
                return;
            }
            if (wifi_match[0] == '\0' &&
                (strstr(line, "Wi-Fi") != nullptr || strstr(line, "WiFi") != nullptr)) {
                snprintf(wifi_match, sizeof(wifi_match), "%s", line);
            }
            if (first_enabled[0] == '\0') {
                snprintf(first_enabled, sizeof(first_enabled), "%s", line);
            }
        }
        if (wifi_match[0] != '\0') {
            snprintf(out, out_cap, "%s", wifi_match);
            return;
        }
        if (first_enabled[0] != '\0') {
            snprintf(out, out_cap, "%s", first_enabled);
            return;
        }
    }

    snprintf(out, out_cap, "Wi-Fi");
}

[[nodiscard]] static bool macos_ns_run(const char *const argv[], char *out, size_t out_cap) {
    char local_buf[512] = {};
    char *dst = (out != nullptr && out_cap > 0) ? out : local_buf;
    size_t cap = (out != nullptr && out_cap > 0) ? out_cap : sizeof(local_buf);
    int rc = -1;
    if (!run_cmd(argv, dst, cap, &rc) || rc != 0) {
        return false;
    }
    if (strstr(dst, "AuthorizationCreate()") != nullptr ||
        strstr(dst, "** Error:") != nullptr ||
        strstr(dst, "is not a recognized network service") != nullptr) {
        return false;
    }
    return true;
}

bool ss_sysproxy_enable(const ss_sysproxy_cfg_t *cfg, ss_sysproxy_state_t *state) {
    if (cfg == nullptr || state == nullptr) {
        return false;
    }
    *state = (ss_sysproxy_state_t){};

    ss_sysproxy_normalize_host(cfg->host, state->resolved_host, sizeof(state->resolved_host));
    state->socks_port = cfg->socks_port != 0 ? cfg->socks_port : 1080;
    state->http_port = cfg->http_port != 0 ? cfg->http_port : state->socks_port;
    state->socks_only = cfg->socks_only;

    if (cfg->backend == SS_PROXY_BACKEND_ENV) {
        state->used_backend = SS_PROXY_BACKEND_ENV;
        state->active = write_proxy_env_file(state->resolved_host, state->socks_port,
                                             state->http_port, state->socks_only,
                                             state->env_file_path, sizeof(state->env_file_path));
        if (state->active) {
            LOG_I("Proxy env file written: %s (run: source %s)", state->env_file_path, state->env_file_path);
        }
        return state->active;
    }

    macos_resolve_service(cfg->service, state->resolved_service, sizeof(state->resolved_service));
    const char *ns = macos_networksetup_bin();

    char socks_port_str[16] = {};
    char http_port_str[16] = {};
    snprintf(socks_port_str, sizeof(socks_port_str), "%u", (unsigned)state->socks_port);
    snprintf(http_port_str, sizeof(http_port_str), "%u", (unsigned)state->http_port);

    char err_out[512] = {};

    const char *cmd_socks_set[] = {
        ns, "-setsocksfirewallproxy", state->resolved_service,
        state->resolved_host, socks_port_str, nullptr
    };
    const char *cmd_socks_on[] = {
        ns, "-setsocksfirewallproxystate", state->resolved_service, "on", nullptr
    };

    if (!macos_ns_run(cmd_socks_set, err_out, sizeof(err_out)) ||
        !macos_ns_run(cmd_socks_on, err_out, sizeof(err_out))) {
        trim_trailing_ws(err_out);
        LOG_E("macOS networksetup failed for service '%s': %s",
              state->resolved_service, err_out[0] ? err_out : "permission denied or unknown service");
        LOG_E("Hint: verify the service name via 'networksetup -listallnetworkservices', "
              "or pass --proxy-service \"Wi-Fi\" (may require sudo on locked systems)");
        return false;
    }

    if (!state->socks_only) {
        const char *cmd_http_set[] = {
            ns, "-setwebproxy", state->resolved_service,
            state->resolved_host, http_port_str, nullptr
        };
        const char *cmd_http_on[] = {
            ns, "-setwebproxystate", state->resolved_service, "on", nullptr
        };
        const char *cmd_https_set[] = {
            ns, "-setsecurewebproxy", state->resolved_service,
            state->resolved_host, http_port_str, nullptr
        };
        const char *cmd_https_on[] = {
            ns, "-setsecurewebproxystate", state->resolved_service, "on", nullptr
        };

        if (!macos_ns_run(cmd_http_set, err_out, sizeof(err_out)) ||
            !macos_ns_run(cmd_http_on, err_out, sizeof(err_out)) ||
            !macos_ns_run(cmd_https_set, err_out, sizeof(err_out)) ||
            !macos_ns_run(cmd_https_on, err_out, sizeof(err_out))) {
            trim_trailing_ws(err_out);
            LOG_W("macOS HTTP/HTTPS proxy setup warning for '%s': %s (SOCKS5 proxy is enabled)",
                  state->resolved_service, err_out[0] ? err_out : "failed");
        }
    }

    const char *cmd_bypass[] = {
        ns, "-setproxybypassdomains", state->resolved_service,
        "127.0.0.1", "localhost", "::1", "*.local",
        "169.254/16", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
        nullptr
    };
    (void)macos_ns_run(cmd_bypass, nullptr, 0);

    (void)write_proxy_env_file(state->resolved_host, state->socks_port,
                               state->http_port, state->socks_only,
                               state->env_file_path, sizeof(state->env_file_path));

    state->used_backend = SS_PROXY_BACKEND_MACOS;
    state->active = true;

    if (state->socks_only) {
        LOG_I("macOS network proxy enabled on '%s': SOCKS5=%s:%u",
              state->resolved_service, state->resolved_host, (unsigned)state->socks_port);
    } else {
        LOG_I("macOS network proxy enabled on '%s': SOCKS5=%s:%u, HTTP/HTTPS=%s:%u",
              state->resolved_service, state->resolved_host, (unsigned)state->socks_port,
              state->resolved_host, (unsigned)state->http_port);
    }
    return true;
}

bool ss_sysproxy_disable(ss_sysproxy_state_t *state, const ss_sysproxy_cfg_t *fallback_cfg) {
    char service[128] = {};
    if (state != nullptr && state->resolved_service[0] != '\0') {
        snprintf(service, sizeof(service), "%s", state->resolved_service);
    } else {
        macos_resolve_service(fallback_cfg != nullptr ? fallback_cfg->service : "auto",
                              service, sizeof(service));
    }

    remove_proxy_env_file(state != nullptr ? state->env_file_path : nullptr);

    if (state != nullptr && state->used_backend == SS_PROXY_BACKEND_ENV) {
        state->active = false;
        LOG_I("Removed proxy env file.");
        return true;
    }

    const char *ns = macos_networksetup_bin();
    const char *cmd_socks_off[] = { ns, "-setsocksfirewallproxystate", service, "off", nullptr };
    const char *cmd_http_off[]  = { ns, "-setwebproxystate", service, "off", nullptr };
    const char *cmd_https_off[] = { ns, "-setsecurewebproxystate", service, "off", nullptr };

    char err_out[512] = {};
    bool ok1 = macos_ns_run(cmd_socks_off, err_out, sizeof(err_out));
    bool ok2 = macos_ns_run(cmd_http_off, nullptr, 0);
    bool ok3 = macos_ns_run(cmd_https_off, nullptr, 0);

    if (state != nullptr) {
        state->active = false;
    }

    if (!ok1 && !ok2 && !ok3) {
        trim_trailing_ws(err_out);
        LOG_E("Failed to disable macOS proxy on '%s': %s",
              service, err_out[0] ? err_out : "networksetup error");
        return false;
    }

    LOG_I("macOS network proxy disabled on '%s'.", service);
    return true;
}

bool ss_sysproxy_print_status(const ss_sysproxy_cfg_t *cfg) {
    char service[128] = {};
    macos_resolve_service(cfg != nullptr ? cfg->service : "auto", service, sizeof(service));

    const char *ns = macos_networksetup_bin();
    char buf[2048] = {};

    printf("macOS Network Service: %s\n", service);

    const char *cmd_socks[] = { ns, "-getsocksfirewallproxy", service, nullptr };
    printf("\n[SOCKS Proxy]\n");
    if (macos_ns_run(cmd_socks, buf, sizeof(buf))) {
        printf("%s", buf);
    } else {
        trim_trailing_ws(buf);
        printf("(unable to query: %s)\n", buf[0] ? buf : "networksetup failed");
        return false;
    }

    const char *cmd_http[] = { ns, "-getwebproxy", service, nullptr };
    printf("\n[HTTP Proxy]\n");
    if (macos_ns_run(cmd_http, buf, sizeof(buf))) {
        printf("%s", buf);
    }

    const char *cmd_https[] = { ns, "-getsecurewebproxy", service, nullptr };
    printf("\n[HTTPS Proxy]\n");
    if (macos_ns_run(cmd_https, buf, sizeof(buf))) {
        printf("%s", buf);
    }

    const char *cmd_bypass[] = { ns, "-getproxybypassdomains", service, nullptr };
    printf("\n[Bypass Domains]\n");
    if (macos_ns_run(cmd_bypass, buf, sizeof(buf))) {
        printf("%s", buf);
    }
    return true;
}

/* ============================================================================
 * Linux / Debian 13 implementation (GNOME gsettings / KDE / NetworkManager Wi-Fi / env)
 * ============================================================================ */
#elif defined(__linux__)

static void ensure_dbus_session_env(void) {
    if (getenv("DBUS_SESSION_BUS_ADDRESS") != nullptr) {
        return;
    }
    char sock[128] = {};
    snprintf(sock, sizeof(sock), "/run/user/%lu/bus", (unsigned long)getuid());
    if (access(sock, R_OK | W_OK) == 0) {
        char addr[160] = {};
        snprintf(addr, sizeof(addr), "unix:path=%s", sock);
        (void)setenv("DBUS_SESSION_BUS_ADDRESS", addr, 0);
    }
}

[[nodiscard]] static bool linux_gnome_available(void) {
    if (!cmd_exists("gsettings")) {
        return false;
    }
    ensure_dbus_session_env();
    if (getenv("DBUS_SESSION_BUS_ADDRESS") == nullptr) {
        return false;
    }
    const char *argv[] = { "gsettings", "list-schemas", nullptr };
    char buf[8192] = {};
    int rc = -1;
    if (!run_cmd(argv, buf, sizeof(buf), &rc) || rc != 0) {
        return false;
    }
    return strstr(buf, "org.gnome.system.proxy") != nullptr;
}

[[nodiscard]] static bool linux_gnome_enable(const char *host, uint16_t socks_port,
                                             uint16_t http_port, bool socks_only) {
    ensure_dbus_session_env();
    char socks_p[16] = {};
    char http_p[16] = {};
    snprintf(socks_p, sizeof(socks_p), "%u", (unsigned)socks_port);
    snprintf(http_p, sizeof(http_p), "%u", (unsigned)http_port);

    const char *c1[] = { "gsettings", "set", "org.gnome.system.proxy.socks", "host", host, nullptr };
    const char *c2[] = { "gsettings", "set", "org.gnome.system.proxy.socks", "port", socks_p, nullptr };
    const char *c3[] = { "gsettings", "set", "org.gnome.system.proxy", "ignore-hosts",
                         "['localhost', '127.0.0.0/8', '::1', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '*.local']",
                         nullptr };
    const char *c4[] = { "gsettings", "set", "org.gnome.system.proxy", "mode", "manual", nullptr };

    char err[512] = {};
    if (!run_cmd(c1, err, sizeof(err), nullptr) ||
        !run_cmd(c2, err, sizeof(err), nullptr)) {
        trim_trailing_ws(err);
        LOG_E("gsettings failed to set GNOME SOCKS proxy: %s", err[0] ? err : "unknown error");
        return false;
    }

    if (!socks_only) {
        const char *h1[] = { "gsettings", "set", "org.gnome.system.proxy.http", "host", host, nullptr };
        const char *h2[] = { "gsettings", "set", "org.gnome.system.proxy.http", "port", http_p, nullptr };
        const char *s1[] = { "gsettings", "set", "org.gnome.system.proxy.https", "host", host, nullptr };
        const char *s2[] = { "gsettings", "set", "org.gnome.system.proxy.https", "port", http_p, nullptr };
        (void)run_cmd(h1, nullptr, 0, nullptr);
        (void)run_cmd(h2, nullptr, 0, nullptr);
        (void)run_cmd(s1, nullptr, 0, nullptr);
        (void)run_cmd(s2, nullptr, 0, nullptr);
    } else {
        const char *h1[] = { "gsettings", "set", "org.gnome.system.proxy.http", "host", "", nullptr };
        const char *h2[] = { "gsettings", "set", "org.gnome.system.proxy.http", "port", "0", nullptr };
        const char *s1[] = { "gsettings", "set", "org.gnome.system.proxy.https", "host", "", nullptr };
        const char *s2[] = { "gsettings", "set", "org.gnome.system.proxy.https", "port", "0", nullptr };
        (void)run_cmd(h1, nullptr, 0, nullptr);
        (void)run_cmd(h2, nullptr, 0, nullptr);
        (void)run_cmd(s1, nullptr, 0, nullptr);
        (void)run_cmd(s2, nullptr, 0, nullptr);
    }

    (void)run_cmd(c3, nullptr, 0, nullptr);
    if (!run_cmd(c4, err, sizeof(err), nullptr)) {
        trim_trailing_ws(err);
        LOG_E("gsettings failed to enable manual mode: %s", err[0] ? err : "unknown error");
        return false;
    }
    return true;
}

[[nodiscard]] static bool linux_gnome_disable(void) {
    if (!linux_gnome_available()) {
        return false;
    }
    const char *c[] = { "gsettings", "set", "org.gnome.system.proxy", "mode", "none", nullptr };
    return run_cmd(c, nullptr, 0, nullptr);
}

static const char *linux_kde_tool(void) {
    if (cmd_exists("kwriteconfig6")) return "kwriteconfig6";
    if (cmd_exists("kwriteconfig5")) return "kwriteconfig5";
    return nullptr;
}

static bool linux_is_kde_session(void) {
    const char *desk = getenv("XDG_CURRENT_DESKTOP");
    if (desk != nullptr && (strstr(desk, "KDE") != nullptr || strstr(desk, "kde") != nullptr)) {
        return true;
    }
    return getenv("KDE_FULL_SESSION") != nullptr;
}

[[nodiscard]] static bool linux_kde_enable(const char *host, uint16_t socks_port,
                                           uint16_t http_port, bool socks_only) {
    const char *tool = linux_kde_tool();
    if (tool == nullptr) {
        LOG_E("kwriteconfig6 / kwriteconfig5 not found");
        return false;
    }
    char url_host[264] = {};
    format_url_host(host, url_host, sizeof(url_host));

    char socks_url[300] = {};
    char http_url[300] = {};
    snprintf(socks_url, sizeof(socks_url), "socks://%s:%u", url_host, (unsigned)socks_port);
    snprintf(http_url, sizeof(http_url), "http://%s:%u", url_host, (unsigned)http_port);

    const char *c1[] = { tool, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", "1", nullptr };
    const char *c2[] = { tool, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "socksProxy", socks_url, nullptr };
    const char *c3[] = { tool, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "NoProxyFor",
                         "localhost,127.0.0.0/8,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16", nullptr };

    if (!run_cmd(c1, nullptr, 0, nullptr) || !run_cmd(c2, nullptr, 0, nullptr)) {
        return false;
    }
    if (!socks_only) {
        const char *h1[] = { tool, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "httpProxy", http_url, nullptr };
        const char *h2[] = { tool, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "httpsProxy", http_url, nullptr };
        (void)run_cmd(h1, nullptr, 0, nullptr);
        (void)run_cmd(h2, nullptr, 0, nullptr);
    }
    (void)run_cmd(c3, nullptr, 0, nullptr);

    if (cmd_exists("dbus-send")) {
        const char *notify[] = {
            "dbus-send", "--type=signal", "/KIO/Scheduler",
            "org.kde.KIO.Scheduler.reparseSlaveConfiguration", "string:", nullptr
        };
        (void)run_cmd(notify, nullptr, 0, nullptr);
    }
    return true;
}

[[nodiscard]] static bool linux_kde_disable(void) {
    const char *tool = linux_kde_tool();
    if (tool == nullptr) {
        return false;
    }
    const char *c1[] = { tool, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", "0", nullptr };
    bool ok = run_cmd(c1, nullptr, 0, nullptr);
    if (ok && cmd_exists("dbus-send")) {
        const char *notify[] = {
            "dbus-send", "--type=signal", "/KIO/Scheduler",
            "org.kde.KIO.Scheduler.reparseSlaveConfiguration", "string:", nullptr
        };
        (void)run_cmd(notify, nullptr, 0, nullptr);
    }
    return ok;
}

/* Parse nmcli terse line "NAME:TYPE:DEVICE" (handling escaped \: in NAME) */
[[nodiscard]] static bool parse_nmcli_active_line(const char *line,
                                                  char *name_out, size_t name_cap,
                                                  char *type_out, size_t type_cap,
                                                  char *dev_out, size_t dev_cap) {
    /* Find last two unescaped colons from the right */
    size_t len = strlen(line);
    const char *c2 = nullptr;
    const char *c1 = nullptr;
    for (size_t i = len; i > 0; i--) {
        if (line[i - 1] == ':' && (i < 2 || line[i - 2] != '\\')) {
            if (c2 == nullptr) {
                c2 = line + i - 1;
            } else {
                c1 = line + i - 1;
                break;
            }
        }
    }
    if (c1 == nullptr || c2 == nullptr) {
        return false;
    }

    size_t ni = 0;
    for (const char *p = line; p < c1 && ni + 1 < name_cap; p++) {
        if (*p == '\\' && (p + 1) < c1 && (*(p + 1) == ':' || *(p + 1) == '\\')) {
            p++;
        }
        name_out[ni++] = *p;
    }
    name_out[ni] = '\0';

    size_t tlen = (size_t)(c2 - (c1 + 1));
    if (tlen >= type_cap) tlen = type_cap - 1;
    memcpy(type_out, c1 + 1, tlen);
    type_out[tlen] = '\0';

    snprintf(dev_out, dev_cap, "%s", c2 + 1);
    trim_trailing_ws(dev_out);
    return name_out[0] != '\0';
}

[[nodiscard]] static bool linux_nm_find_wifi(const char *requested,
                                             char *conn_out, size_t conn_cap,
                                             char *dev_out, size_t dev_cap) {
    conn_out[0] = '\0';
    dev_out[0] = '\0';
    if (!cmd_exists("nmcli")) {
        return false;
    }

    bool explicit_name = (requested != nullptr && requested[0] != '\0' &&
                          strcasecmp(requested, "auto") != 0);

    const char *argv[] = { "nmcli", "-t", "-f", "NAME,TYPE,DEVICE", "connection", "show", "--active", nullptr };
    char buf[4096] = {};
    int rc = -1;
    if (run_cmd(argv, buf, sizeof(buf), &rc) && rc == 0) {
        char fallback_conn[128] = {};
        char fallback_dev[64] = {};
        char *saveptr = nullptr;
        for (char *line = strtok_r(buf, "\n", &saveptr);
             line != nullptr;
             line = strtok_r(nullptr, "\n", &saveptr)) {
            trim_trailing_ws(line);
            char name[128] = {}, type[64] = {}, dev[64] = {};
            if (!parse_nmcli_active_line(line, name, sizeof(name), type, sizeof(type), dev, sizeof(dev))) {
                continue;
            }
            if (explicit_name) {
                if (strcmp(name, requested) == 0 || strcmp(dev, requested) == 0) {
                    snprintf(conn_out, conn_cap, "%s", name);
                    snprintf(dev_out, dev_cap, "%s", dev);
                    return true;
                }
                continue;
            }
            if (strcmp(type, "802-11-wireless") == 0 || strcmp(type, "wifi") == 0) {
                snprintf(conn_out, conn_cap, "%s", name);
                snprintf(dev_out, dev_cap, "%s", dev);
                return true;
            }
            if (fallback_conn[0] == '\0' && strcmp(type, "loopback") != 0 &&
                strcmp(type, "bridge") != 0) {
                snprintf(fallback_conn, sizeof(fallback_conn), "%s", name);
                snprintf(fallback_dev, sizeof(fallback_dev), "%s", dev);
            }
        }
        if (!explicit_name && fallback_conn[0] != '\0') {
            snprintf(conn_out, conn_cap, "%s", fallback_conn);
            snprintf(dev_out, dev_cap, "%s", fallback_dev);
            return true;
        }
    }

    if (explicit_name) {
        snprintf(conn_out, conn_cap, "%s", requested);
        return true;
    }
    return false;
}

[[nodiscard]] static bool linux_nm_enable(const char *conn_name, const char *dev_name,
                                          const char *host, uint16_t http_port) {
    char url_host[264] = {};
    format_url_host(host, url_host, sizeof(url_host));
    char pac_url[320] = {};
    snprintf(pac_url, sizeof(pac_url), "http://%s:%u/proxy.pac", url_host, (unsigned)http_port);

    const char *cmd[] = {
        "nmcli", "connection", "modify", conn_name,
        "proxy.method", "auto",
        "proxy.pac-url", pac_url,
        nullptr
    };
    char err[512] = {};
    if (!run_cmd(cmd, err, sizeof(err), nullptr)) {
        trim_trailing_ws(err);
        LOG_E("nmcli failed to configure Wi-Fi connection '%s': %s",
              conn_name, err[0] ? err : "permission denied or unknown connection");
        return false;
    }
    if (dev_name != nullptr && dev_name[0] != '\0') {
        const char *reapply[] = { "nmcli", "device", "reapply", dev_name, nullptr };
        (void)run_cmd(reapply, nullptr, 0, nullptr);
    }
    return true;
}

[[nodiscard]] static bool linux_nm_disable(const char *conn_name, const char *dev_name) {
    if (!cmd_exists("nmcli") || conn_name == nullptr || conn_name[0] == '\0') {
        return false;
    }
    const char *cmd[] = {
        "nmcli", "connection", "modify", conn_name,
        "proxy.method", "none",
        "proxy.pac-url", "",
        nullptr
    };
    bool ok = run_cmd(cmd, nullptr, 0, nullptr);
    if (ok && dev_name != nullptr && dev_name[0] != '\0') {
        const char *reapply[] = { "nmcli", "device", "reapply", dev_name, nullptr };
        (void)run_cmd(reapply, nullptr, 0, nullptr);
    }
    return ok;
}

bool ss_sysproxy_enable(const ss_sysproxy_cfg_t *cfg, ss_sysproxy_state_t *state) {
    if (cfg == nullptr || state == nullptr) {
        return false;
    }
    *state = (ss_sysproxy_state_t){};

    ss_sysproxy_normalize_host(cfg->host, state->resolved_host, sizeof(state->resolved_host));
    state->socks_port = cfg->socks_port != 0 ? cfg->socks_port : 1080;
    state->http_port = cfg->http_port != 0 ? cfg->http_port : state->socks_port;
    state->socks_only = cfg->socks_only;

    (void)write_proxy_env_file(state->resolved_host, state->socks_port,
                               state->http_port, state->socks_only,
                               state->env_file_path, sizeof(state->env_file_path));

    ss_sysproxy_backend_t want = cfg->backend;
    bool explicit_service = (cfg->service[0] != '\0' && strcasecmp(cfg->service, "auto") != 0);

    if (want == SS_PROXY_BACKEND_ENV) {
        state->used_backend = SS_PROXY_BACKEND_ENV;
        state->active = (state->env_file_path[0] != '\0');
        if (state->active) {
            LOG_I("Debian 13 shell proxy env written: %s (run: source %s)",
                  state->env_file_path, state->env_file_path);
        }
        return state->active;
    }

    if (want == SS_PROXY_BACKEND_GNOME) {
        if (!linux_gnome_available()) {
            LOG_E("GNOME gsettings (org.gnome.system.proxy) is not available in this session");
            return false;
        }
        if (!linux_gnome_enable(state->resolved_host, state->socks_port,
                                state->http_port, state->socks_only)) {
            return false;
        }
        state->used_backend = SS_PROXY_BACKEND_GNOME;
        state->active = true;
        LOG_I("Debian 13 GNOME network proxy enabled: SOCKS5=%s:%u%s",
              state->resolved_host, (unsigned)state->socks_port,
              state->socks_only ? "" : " (HTTP/HTTPS enabled)");
        return true;
    }

    if (want == SS_PROXY_BACKEND_KDE) {
        if (!linux_kde_enable(state->resolved_host, state->socks_port,
                              state->http_port, state->socks_only)) {
            return false;
        }
        state->used_backend = SS_PROXY_BACKEND_KDE;
        state->active = true;
        LOG_I("Debian 13 KDE network proxy enabled: SOCKS5=%s:%u",
              state->resolved_host, (unsigned)state->socks_port);
        return true;
    }

    if (want == SS_PROXY_BACKEND_NM) {
        if (!linux_nm_find_wifi(cfg->service, state->resolved_service, sizeof(state->resolved_service),
                                state->resolved_device, sizeof(state->resolved_device))) {
            LOG_E("No active NetworkManager Wi-Fi/network connection found (pass --proxy-service <name>)");
            return false;
        }
        if (!linux_nm_enable(state->resolved_service, state->resolved_device,
                             state->resolved_host, state->http_port)) {
            return false;
        }
        state->used_backend = SS_PROXY_BACKEND_NM;
        state->active = true;
        LOG_I("Debian 13 NetworkManager proxy enabled on '%s' (PAC: http://%s:%u/proxy.pac)",
              state->resolved_service, state->resolved_host, (unsigned)state->http_port);
        return true;
    }

    /* AUTO mode on Debian 13 */
    if (explicit_service) {
        /* User explicitly named a Wi-Fi/NM connection */
        if (linux_nm_find_wifi(cfg->service, state->resolved_service, sizeof(state->resolved_service),
                               state->resolved_device, sizeof(state->resolved_device)) &&
            linux_nm_enable(state->resolved_service, state->resolved_device,
                            state->resolved_host, state->http_port)) {
            state->used_backend = SS_PROXY_BACKEND_NM;
            state->active = true;
            if (linux_gnome_available() &&
                linux_gnome_enable(state->resolved_host, state->socks_port,
                                   state->http_port, state->socks_only)) {
                state->also_nm = true;
                state->used_backend = SS_PROXY_BACKEND_GNOME;
                LOG_I("Debian 13 GNOME + NetworkManager ('%s') proxy enabled: SOCKS5=%s:%u, HTTP/PAC=%s:%u",
                      state->resolved_service, state->resolved_host, (unsigned)state->socks_port,
                      state->resolved_host, (unsigned)state->http_port);
            } else {
                LOG_I("Debian 13 NetworkManager proxy enabled on '%s' (PAC: http://%s:%u/proxy.pac)",
                      state->resolved_service, state->resolved_host, (unsigned)state->http_port);
            }
            return true;
        }
        return false;
    }

    if (linux_is_kde_session() && linux_kde_tool() != nullptr &&
        linux_kde_enable(state->resolved_host, state->socks_port,
                         state->http_port, state->socks_only)) {
        state->used_backend = SS_PROXY_BACKEND_KDE;
        state->active = true;
        LOG_I("Debian 13 KDE network proxy enabled: SOCKS5=%s:%u",
              state->resolved_host, (unsigned)state->socks_port);
        return true;
    }

    if (linux_gnome_available() &&
        linux_gnome_enable(state->resolved_host, state->socks_port,
                           state->http_port, state->socks_only)) {
        state->used_backend = SS_PROXY_BACKEND_GNOME;
        state->active = true;
        LOG_I("Debian 13 GNOME network proxy enabled: SOCKS5=%s:%u, HTTP/HTTPS=%s:%u",
              state->resolved_host, (unsigned)state->socks_port,
              state->resolved_host, (unsigned)state->http_port);
        return true;
    }

    if (linux_nm_find_wifi("auto", state->resolved_service, sizeof(state->resolved_service),
                           state->resolved_device, sizeof(state->resolved_device)) &&
        linux_nm_enable(state->resolved_service, state->resolved_device,
                        state->resolved_host, state->http_port)) {
        state->used_backend = SS_PROXY_BACKEND_NM;
        state->active = true;
        LOG_I("Debian 13 NetworkManager Wi-Fi proxy enabled on '%s' (PAC: http://%s:%u/proxy.pac)",
              state->resolved_service, state->resolved_host, (unsigned)state->http_port);
        return true;
    }

    /* Headless Debian 13 fallback: proxy.env file */
    if (state->env_file_path[0] != '\0') {
        state->used_backend = SS_PROXY_BACKEND_ENV;
        state->active = true;
        LOG_W("No desktop (GNOME/KDE) or active NetworkManager Wi-Fi session detected.");
        LOG_I("Wrote shell proxy environment file: %s", state->env_file_path);
        LOG_I("Activate in your terminal with:  source %s", state->env_file_path);
        return true;
    }

    LOG_E("Unable to enable system proxy on this Debian host");
    return false;
}

bool ss_sysproxy_disable(ss_sysproxy_state_t *state, const ss_sysproxy_cfg_t *fallback_cfg) {
    remove_proxy_env_file(state != nullptr ? state->env_file_path : nullptr);

    bool any_disabled = false;

    if (state != nullptr && state->active) {
        switch (state->used_backend) {
        case SS_PROXY_BACKEND_GNOME:
            any_disabled = linux_gnome_disable();
            if (state->also_nm && state->resolved_service[0] != '\0') {
                (void)linux_nm_disable(state->resolved_service, state->resolved_device);
            }
            break;
        case SS_PROXY_BACKEND_KDE:
            any_disabled = linux_kde_disable();
            break;
        case SS_PROXY_BACKEND_NM:
            any_disabled = linux_nm_disable(state->resolved_service, state->resolved_device);
            break;
        case SS_PROXY_BACKEND_ENV:
            any_disabled = true;
            break;
        default:
            break;
        }
        state->active = false;
        LOG_I("Debian 13 system proxy disabled (%s).", ss_sysproxy_backend_name(state->used_backend));
        return any_disabled;
    }

    /* Standalone --sys-proxy-off */
    ss_sysproxy_backend_t want = fallback_cfg != nullptr ? fallback_cfg->backend : SS_PROXY_BACKEND_AUTO;
    const char *req_svc = fallback_cfg != nullptr ? fallback_cfg->service : "auto";

    if (want == SS_PROXY_BACKEND_GNOME || want == SS_PROXY_BACKEND_AUTO) {
        if (linux_gnome_disable()) {
            LOG_I("Disabled Debian 13 GNOME system proxy.");
            any_disabled = true;
        }
    }
    if (want == SS_PROXY_BACKEND_KDE || (want == SS_PROXY_BACKEND_AUTO && linux_is_kde_session())) {
        if (linux_kde_disable()) {
            LOG_I("Disabled Debian 13 KDE system proxy.");
            any_disabled = true;
        }
    }
    if (want == SS_PROXY_BACKEND_NM || want == SS_PROXY_BACKEND_AUTO) {
        char conn[128] = {}, dev[64] = {};
        if (linux_nm_find_wifi(req_svc, conn, sizeof(conn), dev, sizeof(dev))) {
            if (linux_nm_disable(conn, dev)) {
                LOG_I("Disabled Debian 13 NetworkManager proxy on '%s'.", conn);
                any_disabled = true;
            }
        }
    }

    if (!any_disabled) {
        LOG_I("Proxy env file cleared (no active GNOME/KDE/NetworkManager proxy required reset).");
    }
    return true;
}

bool ss_sysproxy_print_status(const ss_sysproxy_cfg_t *cfg) {
    char buf[2048] = {};
    bool printed = false;

    if (linux_gnome_available()) {
        printed = true;
        printf("[GNOME System Proxy (gsettings)]\n");
        const char *q_mode[]  = { "gsettings", "get", "org.gnome.system.proxy", "mode", nullptr };
        const char *q_shost[] = { "gsettings", "get", "org.gnome.system.proxy.socks", "host", nullptr };
        const char *q_sport[] = { "gsettings", "get", "org.gnome.system.proxy.socks", "port", nullptr };
        const char *q_hhost[] = { "gsettings", "get", "org.gnome.system.proxy.http", "host", nullptr };
        const char *q_hport[] = { "gsettings", "get", "org.gnome.system.proxy.http", "port", nullptr };
        const char *q_sh2[]   = { "gsettings", "get", "org.gnome.system.proxy.https", "host", nullptr };
        const char *q_sp2[]   = { "gsettings", "get", "org.gnome.system.proxy.https", "port", nullptr };
        if (run_cmd(q_mode, buf, sizeof(buf), nullptr)) { trim_trailing_ws(buf); printf("  mode:  %s\n", buf); }
        if (run_cmd(q_shost, buf, sizeof(buf), nullptr)) { trim_trailing_ws(buf); printf("  socks: %s", buf); }
        if (run_cmd(q_sport, buf, sizeof(buf), nullptr)) { trim_trailing_ws(buf); printf(":%s\n", buf); }
        if (run_cmd(q_hhost, buf, sizeof(buf), nullptr)) { trim_trailing_ws(buf); printf("  http:  %s", buf); }
        if (run_cmd(q_hport, buf, sizeof(buf), nullptr)) { trim_trailing_ws(buf); printf(":%s\n", buf); }
        if (run_cmd(q_sh2, buf, sizeof(buf), nullptr))   { trim_trailing_ws(buf); printf("  https: %s", buf); }
        if (run_cmd(q_sp2, buf, sizeof(buf), nullptr))   { trim_trailing_ws(buf); printf(":%s\n", buf); }
    }

    char conn[128] = {}, dev[64] = {};
    if (linux_nm_find_wifi(cfg != nullptr ? cfg->service : "auto", conn, sizeof(conn), dev, sizeof(dev))) {
        printed = true;
        printf("\n[NetworkManager Connection: %s (%s)]\n", conn, dev[0] ? dev : "n/a");
        const char *q_nm[] = { "nmcli", "-f", "proxy.method,proxy.pac-url", "connection", "show", conn, nullptr };
        if (run_cmd(q_nm, buf, sizeof(buf), nullptr)) {
            printf("%s", buf);
        }
    }

    const char *home = getenv("HOME");
    if (home != nullptr && home[0] != '\0') {
        char env_path[512] = {};
        if (snprintf(env_path, sizeof(env_path), "%s/.config/shadowsocks-c/proxy.env", home) < (int)sizeof(env_path) &&
            access(env_path, R_OK) == 0) {
            printed = true;
            printf("\n[Shell Env File: %s (active)]\n", env_path);
        }
    }

    if (!printed) {
        printf("No GNOME, NetworkManager, or active proxy.env configuration detected.\n");
        printf("Use 'eval \"$(ss-local --print-env)\"' for terminal-only proxy usage.\n");
    }
    return true;
}

#else

bool ss_sysproxy_enable(const ss_sysproxy_cfg_t *cfg, ss_sysproxy_state_t *state) {
    (void)cfg;
    (void)state;
    LOG_E("System proxy control is only supported on macOS and Linux");
    return false;
}

bool ss_sysproxy_disable(ss_sysproxy_state_t *state, const ss_sysproxy_cfg_t *fallback_cfg) {
    (void)state;
    (void)fallback_cfg;
    return false;
}

bool ss_sysproxy_print_status(const ss_sysproxy_cfg_t *cfg) {
    (void)cfg;
    printf("System proxy status is only supported on macOS and Linux.\n");
    return false;
}

#endif
