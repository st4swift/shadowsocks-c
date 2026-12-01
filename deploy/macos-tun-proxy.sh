#!/usr/bin/env bash
set -euo pipefail

# macOS Pure-CLI utun Transparent Proxy Launcher for shadowsocks-c (ss-local)
# Routes ALL macOS TCP/UDP traffic (including native apps like official Gemini.app
# that bypass macOS Wi-Fi System Proxy) through local ss-local via a utun interface.
# Compatible with macOS default GNU Bash 3.2+.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
STATE_FILE="/var/run/ss-macos-tun.state"

# Ensure Homebrew & system sbin paths are searchable even under sudo secure_path
export PATH="/opt/homebrew/bin:/usr/local/bin:/usr/sbin:/sbin:/usr/bin:/bin:${PATH}"

# Defaults
SS_BIN=""
CONFIG_FILE=""
SERVER_HOST=""
SERVER_PORT=""
PASSWORD=""
METHOD=""
LOCAL_PORT="1080"
LOCAL_PORT_SET=0
TIMEOUT_ARG=""
IPV6_FIRST=0
VERBOSE=0

ATTACH_ONLY=0
ENGINE_REQ="auto"
TUN_DEV=""
DNS_STRATEGY="virtual"
DNS_SERVERS_RAW="1.1.1.1,8.8.8.8"
NET_SERVICE=""
KEEP_IPV6=0
DO_CHECK=0
DO_RESTORE=0
DRY_RUN=0
EXTRA_BYPASS=()

# Runtime state (populated during start, used by cleanup)
CLEANED_UP=0
SS_PID=""
TUN_PID=""
ENGINE_USED=""
ORIG_GW=""
PHYS_IF=""
RESOLVED_SERVICE=""
ORIG_DNS_STR=""
DNS_CHANGED=0
IPV6_CHANGED=0
TUN2SOCKS_ROUTES_ADDED=0
SERVER_IPV4S=()
SERVER_IPV6S=()

usage() {
    cat <<'EOF'
Usage:
  sudo ./deploy/macos-tun-proxy.sh -c <client.json> [options]
  sudo ./deploy/macos-tun-proxy.sh -s <server> -p <port> -k <psk> [-m <method>] [options]
  sudo ./deploy/macos-tun-proxy.sh --attach -s <server> [-l <local_port>] [options]
  sudo ./deploy/macos-tun-proxy.sh --restore
  ./deploy/macos-tun-proxy.sh --check

Pure-CLI macOS utun transparent proxy for shadowsocks-c (ss-local).
Captures OS-level TCP/UDP traffic (including native macOS apps such as Gemini.app
that ignore macOS Wi-Fi System Proxy settings), prevents routing loops and DNS
leaks, and automatically restores all macOS routes, DNS, and IPv6 on Ctrl+C.

Prerequisite (install once via Homebrew):
  brew install tun2proxy
  (Also supports xjasonlyu/tun2socks if 'tun2socks' is installed in PATH)

Shadowsocks Options:
  -c, --config <file>          Client JSON config (e.g. config.client.example.json)
  -s, --server <host>          Remote ss-server IPv4, IPv6, or domain
  -p, --server-port <port>     Remote ss-server port (default: 8388 or from JSON)
  -k, --password <psk>         Base64 PSK (SIP022) or password (AEAD-2017)
  -m, --method <cipher>        Cipher method (default: 2022-blake3-aes-256-gcm)
  -l, --local-port <port>      Local ss-local SOCKS5 port (default: 1080 or from JSON)
  -t, --timeout <seconds>      Idle timeout in seconds
  -6, --ipv6-first             Prefer IPv6 (AAAA) when resolving remote server domain
  -v, --verbose                Enable DEBUG logging for ss-local and TUN engine

TUN & macOS Options:
  --attach                     Attach TUN to an already-running ss-local (must have -u for UDP)
  --engine <auto|tun2proxy|tun2socks>
                               Select TUN engine (default: auto, prefers tun2proxy)
  --tun <utunN>                Explicit utun interface name (default: auto-pick free utun)
  --dns <virtual|over-tcp|direct>
                               DNS strategy for tun2proxy (default: virtual = Fake-IP remote DNS)
  --dns-servers <ip1,ip2|keep> Temporary macOS Wi-Fi DNS so queries enter utun instead of
                               local router (default: 1.1.1.1,8.8.8.8; 'keep' = do not touch DNS)
  --service <name>             macOS network service name (default: auto-detect, e.g. "Wi-Fi")
  --bypass <ip_or_cidr>        Additional IP or CIDR to bypass TUN (repeatable)
  --keep-ipv6                  Do not switch Wi-Fi IPv6 to link-local during IPv4 TUN session
  --bin <path>                 Path to ss-local binary (default: auto-detect in dist/)
  --check                      Check ss-local and TUN engine availability (no sudo required)
  --dry-run                    Validate arguments and show planned setup without changing network
  --restore                    Emergency restore of macOS routes, DNS, and IPv6 from saved state
  -h, --help                   Show this help message

Examples:
  # 1. Check prerequisites
  ./deploy/macos-tun-proxy.sh --check

  # 2. One-click start with client JSON config (Ctrl+C restores everything)
  sudo ./deploy/macos-tun-proxy.sh -c config.client.example.json

  # 3. One-click start with CLI flags
  sudo ./deploy/macos-tun-proxy.sh \
      -s 1.2.3.4 -p 8388 -m 2022-blake3-aes-256-gcm -k "<Base64-PSK>"

  # 4. Emergency restore if terminal was force-killed (kill -9)
  sudo ./deploy/macos-tun-proxy.sh --restore
EOF
}

die() {
    echo "Error: $*" >&2
    exit 1
}

require_arg() {
    local opt="$1"
    local val="${2:-}"
    if [[ -z "${val}" ]]; then
        die "option '${opt}' requires a value"
    fi
}

sh_quote() {
    printf "'%s'" "${1//\'/\'\\\'\'}"
}

# Detect ss-local binary
find_ss_bin() {
    if [[ -n "${SS_BIN}" ]]; then
        printf '%s' "${SS_BIN}"
        return
    fi
    local arch
    arch="$(uname -m)"
    if [[ -x "${PROJECT_DIR}/dist/ss-local-macos-${arch}" ]]; then
        printf '%s' "${PROJECT_DIR}/dist/ss-local-macos-${arch}"
    elif [[ -x "${PROJECT_DIR}/ss-local" ]]; then
        printf '%s' "${PROJECT_DIR}/ss-local"
    elif command -v ss-local >/dev/null 2>&1; then
        command -v ss-local
    else
        printf '%s' "${PROJECT_DIR}/dist/ss-local-macos-${arch}"
    fi
}

# Detect TUN binary (returns "engine:path")
find_tun_engine() {
    local req="$1"
    if [[ "${req}" == "auto" || "${req}" == "tun2proxy" ]]; then
        if command -v tun2proxy-bin >/dev/null 2>&1; then
            printf 'tun2proxy:%s' "$(command -v tun2proxy-bin)"
            return 0
        fi
        if command -v tun2proxy >/dev/null 2>&1; then
            printf 'tun2proxy:%s' "$(command -v tun2proxy)"
            return 0
        fi
        if [[ "${req}" == "tun2proxy" ]]; then
            return 1
        fi
    fi
    if [[ "${req}" == "auto" || "${req}" == "tun2socks" ]]; then
        if command -v tun2socks >/dev/null 2>&1; then
            printf 'tun2socks:%s' "$(command -v tun2socks)"
            return 0
        fi
    fi
    return 1
}

# Lightweight JSON field extractor for flat client JSON config
json_get_string() {
    local file="$1"
    local key="$2"
    awk -v k="\"${key}\"" '
        index($0, k) {
            line = $0
            sub(".*" k "[ \t]*:[ \t]*\"", "", line)
            sub("\".*", "", line)
            print line
            exit
        }
    ' "${file}"
}

json_get_int() {
    local file="$1"
    local key="$2"
    awk -v k="\"${key}\"" '
        index($0, k) {
            line = $0
            if (match(line, k "[ \t]*:[ \t]*[0-9]+")) {
                tok = substr(line, RSTART, RLENGTH)
                sub(".*:[ \t]*", "", tok)
                print tok
                exit
            }
        }
    ' "${file}"
}

is_ipv4() {
    [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]
}

is_ipv6() {
    [[ "$1" == *:* ]]
}

strip_brackets() {
    local s="$1"
    if [[ "${s}" == \[*\] ]]; then
        s="${s#\[}"
        s="${s%\]}"
    fi
    printf '%s' "${s}"
}

resolve_server_ips() {
    local raw_host
    raw_host="$(strip_brackets "$1")"
    SERVER_IPV4S=()
    SERVER_IPV6S=()

    if is_ipv4 "${raw_host}"; then
        SERVER_IPV4S+=("${raw_host}")
        return 0
    fi
    if is_ipv6 "${raw_host}"; then
        SERVER_IPV6S+=("${raw_host}")
        return 0
    fi

    # Resolve domain using native macOS dscacheutil
    local out line ip
    out="$(/usr/bin/dscacheutil -q host -a name "${raw_host}" 2>/dev/null || true)"
    while IFS= read -r line; do
        case "${line}" in
            "ip_address: "*)
                ip="${line#ip_address: }"
                if is_ipv4 "${ip}"; then
                    SERVER_IPV4S+=("${ip}")
                fi
                ;;
            "ipv6_address: "*)
                ip="${line#ipv6_address: }"
                if is_ipv6 "${ip}"; then
                    SERVER_IPV6S+=("${ip}")
                fi
                ;;
        esac
    done <<EOF
${out}
EOF

    if [[ ${#SERVER_IPV4S[@]} -eq 0 && ${#SERVER_IPV6S[@]} -eq 0 ]]; then
        return 1
    fi
    return 0
}

pick_free_utun() {
    local n
    for n in 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25; do
        if ! /sbin/ifconfig "utun${n}" >/dev/null 2>&1; then
            printf 'utun%d' "${n}"
            return 0
        fi
    done
    return 1
}

detect_service_for_iface() {
    local iface="$1"
    local order_out prev_svc="" line svc
    order_out="$(/usr/sbin/networksetup -listnetworkserviceorder 2>/dev/null || true)"
    while IFS= read -r line; do
        case "${line}" in
            \([0-9]*\)\ *)
                prev_svc="${line#*) }"
                ;;
            *"Device: ${iface})"*)
                if [[ -n "${prev_svc}" ]]; then
                    printf '%s' "${prev_svc}"
                    return 0
                fi
                ;;
        esac
    done <<EOF
${order_out}
EOF
    # Fallback: prefer Wi-Fi if active
    svc="$(/usr/sbin/networksetup -listallnetworkservices 2>/dev/null | grep -E '^Wi-Fi$|^AirPort$' | head -n 1 || true)"
    if [[ -n "${svc}" ]]; then
        printf '%s' "${svc}"
    else
        printf 'Wi-Fi'
    fi
}

flush_macos_dns() {
    /usr/bin/dscacheutil -flushcache >/dev/null 2>&1 || true
    /usr/bin/killall -HUP mDNSResponder >/dev/null 2>&1 || true
}

restore_from_state_file() {
    if [[ ! -f "${STATE_FILE}" ]]; then
        echo "No saved TUN state found at ${STATE_FILE}."
        echo "Flushing DNS cache and checking Wi-Fi DNS/IPv6..."
        flush_macos_dns
        return 0
    fi

    # shellcheck disable=SC1090
    source "${STATE_FILE}"

    echo "==> Restoring macOS network configuration from ${STATE_FILE}..."

    # Remove split default routes if still pointing to TUN
    /sbin/route -n delete -net 0.0.0.0/1 >/dev/null 2>&1 || true
    /sbin/route -n delete -net 128.0.0.0/1 >/dev/null 2>&1 || true

    # Remove LAN & server host routes if saved
    if [[ -n "${SAVED_LAN_ROUTES:-}" ]]; then
        local net
        for net in ${SAVED_LAN_ROUTES}; do
            /sbin/route -n delete -net "${net}" >/dev/null 2>&1 || true
        done
    fi
    if [[ -n "${SAVED_SERVER_IPV4S:-}" ]]; then
        local sip
        for sip in ${SAVED_SERVER_IPV4S}; do
            /sbin/route -n delete -host "${sip}" >/dev/null 2>&1 || true
        done
    fi
    if [[ -n "${SAVED_EXTRA_BYPASS:-}" ]]; then
        local bp
        for bp in ${SAVED_EXTRA_BYPASS}; do
            if [[ "${bp}" == */* ]]; then
                /sbin/route -n delete -net "${bp}" >/dev/null 2>&1 || true
            else
                /sbin/route -n delete -host "${bp}" >/dev/null 2>&1 || true
            fi
        done
    fi

    if [[ "${SAVED_DNS_CHANGED:-0}" -eq 1 && -n "${SAVED_SERVICE:-}" ]]; then
        if [[ -z "${SAVED_ORIG_DNS:-}" || "${SAVED_ORIG_DNS}" == "empty" ]]; then
            /usr/sbin/networksetup -setdnsservers "${SAVED_SERVICE}" empty >/dev/null 2>&1 || true
        else
            # shellcheck disable=SC2086
            /usr/sbin/networksetup -setdnsservers "${SAVED_SERVICE}" ${SAVED_ORIG_DNS} >/dev/null 2>&1 || true
        fi
        echo "    Restored DNS on '${SAVED_SERVICE}': ${SAVED_ORIG_DNS:-empty}"
    fi

    if [[ "${SAVED_IPV6_CHANGED:-0}" -eq 1 && -n "${SAVED_SERVICE:-}" ]]; then
        /usr/sbin/networksetup -setv6automatic "${SAVED_SERVICE}" >/dev/null 2>&1 || true
        echo "    Restored IPv6 (Automatic) on '${SAVED_SERVICE}'"
    fi

    flush_macos_dns
    rm -f "${STATE_FILE}"
    echo "==> macOS network routes, DNS, and IPv6 restored."
}

# Parse CLI arguments
while [[ $# -gt 0 ]]; do
    case "$1" in
        -c|--config)
            require_arg "$1" "${2:-}"
            CONFIG_FILE="$2"
            shift 2
            ;;
        -s|--server)
            require_arg "$1" "${2:-}"
            SERVER_HOST="$2"
            shift 2
            ;;
        -p|--server-port)
            require_arg "$1" "${2:-}"
            SERVER_PORT="$2"
            shift 2
            ;;
        -k|--password)
            require_arg "$1" "${2:-}"
            PASSWORD="$2"
            shift 2
            ;;
        -m|--method)
            require_arg "$1" "${2:-}"
            METHOD="$2"
            shift 2
            ;;
        -l|--local-port)
            require_arg "$1" "${2:-}"
            LOCAL_PORT="$2"
            LOCAL_PORT_SET=1
            shift 2
            ;;
        -t|--timeout)
            require_arg "$1" "${2:-}"
            TIMEOUT_ARG="$2"
            shift 2
            ;;
        -6|--ipv6-first)
            IPV6_FIRST=1
            shift
            ;;
        -v|--verbose)
            VERBOSE=1
            shift
            ;;
        --attach)
            ATTACH_ONLY=1
            shift
            ;;
        --engine)
            require_arg "$1" "${2:-}"
            ENGINE_REQ="$2"
            shift 2
            ;;
        --tun)
            require_arg "$1" "${2:-}"
            TUN_DEV="$2"
            shift 2
            ;;
        --dns)
            require_arg "$1" "${2:-}"
            DNS_STRATEGY="$2"
            shift 2
            ;;
        --dns-servers)
            require_arg "$1" "${2:-}"
            DNS_SERVERS_RAW="$2"
            shift 2
            ;;
        --service)
            require_arg "$1" "${2:-}"
            NET_SERVICE="$2"
            shift 2
            ;;
        --bypass)
            require_arg "$1" "${2:-}"
            EXTRA_BYPASS+=("$2")
            shift 2
            ;;
        --keep-ipv6)
            KEEP_IPV6=1
            shift
            ;;
        --bin)
            require_arg "$1" "${2:-}"
            SS_BIN="$2"
            shift 2
            ;;
        --check)
            DO_CHECK=1
            shift
            ;;
        --restore)
            DO_RESTORE=1
            shift
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            die "unknown option '$1' (run with --help for usage)"
            ;;
    esac
done

# OS guard
if [[ "$(uname -s)" != "Darwin" ]]; then
    die "this script is designed for macOS (Darwin), got $(uname -s)"
fi

# --check mode (no sudo required)
if [[ "${DO_CHECK}" -eq 1 ]]; then
    RESOLVED_SS="$(find_ss_bin)"
    echo "==> macOS utun Transparent Proxy Prerequisite Check"
    if [[ -x "${RESOLVED_SS}" ]]; then
        echo "  [OK] ss-local:    ${RESOLVED_SS}"
    else
        echo "  [MISSING] ss-local not found at '${RESOLVED_SS}' (run: make macos-dist)"
    fi

    TUN_INFO=""
    if TUN_INFO="$(find_tun_engine "${ENGINE_REQ}")"; then
        echo "  [OK] TUN engine:  ${TUN_INFO%%:*} (${TUN_INFO#*:})"
    else
        echo "  [MISSING] No TUN engine found (tun2proxy-bin / tun2proxy / tun2socks)"
        echo ""
        echo "  Install tun2proxy (recommended, Homebrew Core):"
        echo "    brew install tun2proxy"
        echo ""
        echo "  Or install xjasonlyu/tun2socks from GitHub Releases:"
        echo "    https://github.com/xjasonlyu/tun2socks/releases"
        exit 1
    fi

    if [[ -f "${STATE_FILE}" ]]; then
        echo "  [WARN] Found leftover state file: ${STATE_FILE}"
        echo "         Run 'sudo $0 --restore' if a previous session was killed abruptly."
    fi
    exit 0
fi

# --restore mode
if [[ "${DO_RESTORE}" -eq 1 ]]; then
    if [[ "$(id -u)" -ne 0 ]]; then
        die "--restore requires root privileges: sudo $0 --restore"
    fi
    restore_from_state_file
    exit 0
fi

# Validate options
case "${ENGINE_REQ}" in
    auto|tun2proxy|tun2socks) ;;
    *) die "invalid --engine '${ENGINE_REQ}' (expected auto, tun2proxy, or tun2socks)" ;;
esac

case "${DNS_STRATEGY}" in
    virtual|over-tcp|direct) ;;
    *) die "invalid --dns '${DNS_STRATEGY}' (expected virtual, over-tcp, or direct)" ;;
esac

if [[ -n "${TUN_DEV}" && ! "${TUN_DEV}" =~ ^utun[0-9]+$ ]]; then
    die "macOS --tun must be named utun<N> (e.g. utun9), got '${TUN_DEV}'"
fi

# Fill SERVER_HOST / LOCAL_PORT from config file if not explicitly passed on CLI
if [[ -n "${CONFIG_FILE}" ]]; then
    [[ -f "${CONFIG_FILE}" ]] || die "config file not found: '${CONFIG_FILE}'"
    if [[ -z "${SERVER_HOST}" ]]; then
        SERVER_HOST="$(json_get_string "${CONFIG_FILE}" "server")"
    fi
    if [[ "${LOCAL_PORT_SET}" -eq 0 ]]; then
        JSON_LP="$(json_get_int "${CONFIG_FILE}" "local_port")"
        if [[ -n "${JSON_LP}" ]]; then
            LOCAL_PORT="${JSON_LP}"
        fi
    fi
fi

if ! [[ "${LOCAL_PORT}" =~ ^[0-9]+$ ]] || [[ "${LOCAL_PORT}" -lt 1 || "${LOCAL_PORT}" -gt 65535 ]]; then
    die "invalid --local-port '${LOCAL_PORT}'"
fi

if [[ -z "${SERVER_HOST}" ]]; then
    die "missing remote server address (-s <host> or \"server\" in -c <client.json>); required to prevent TUN routing loops"
fi

if [[ "${ATTACH_ONLY}" -eq 0 && -z "${CONFIG_FILE}" && -z "${PASSWORD}" ]]; then
    die "missing -k <password> (or provide -c <client.json>, or use --attach for an already-running ss-local)"
fi

RESOLVED_SS="$(find_ss_bin)"
if [[ "${ATTACH_ONLY}" -eq 0 && ! -x "${RESOLVED_SS}" ]]; then
    die "ss-local binary not found at '${RESOLVED_SS}' (run 'make macos-dist' or pass --bin <path>)"
fi

TUN_INFO=""
if ! TUN_INFO="$(find_tun_engine "${ENGINE_REQ}")"; then
    echo "Error: no TUN engine found (looked for tun2proxy-bin, tun2proxy, tun2socks)." >&2
    echo "" >&2
    echo "Install tun2proxy via Homebrew (recommended):" >&2
    echo "  brew install tun2proxy" >&2
    exit 1
fi
ENGINE_USED="${TUN_INFO%%:*}"
TUN_BIN="${TUN_INFO#*:}"

if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "==> [dry-run] macOS utun Transparent Proxy Plan"
    if [[ "${ATTACH_ONLY}" -eq 1 ]]; then
        echo "    ss-local:     [attach existing on 127.0.0.1:${LOCAL_PORT}]"
    else
        echo "    ss-local:     ${RESOLVED_SS}"
    fi
    echo "    Config file:  ${CONFIG_FILE:-<none>}"
    echo "    Remote srv:   ${SERVER_HOST}${SERVER_PORT:+:${SERVER_PORT}}"
    echo "    Local SOCKS5: 127.0.0.1:${LOCAL_PORT} (TCP+UDP)"
    echo "    TUN engine:   ${ENGINE_USED} (${TUN_BIN})"
    echo "    TUN device:   ${TUN_DEV:-<auto utun9+>}"
    if [[ "${ENGINE_USED}" == "tun2proxy" ]]; then
        echo "    DNS strategy: ${DNS_STRATEGY}"
    fi
    echo "    Wi-Fi DNS:    ${DNS_SERVERS_RAW} (auto-restored on exit)"
    echo "    Keep IPv6:    ${KEEP_IPV6}"
    if [[ ${#EXTRA_BYPASS[@]} -gt 0 ]]; then
        echo "    Extra bypass: ${EXTRA_BYPASS[*]}"
    fi
    echo ""
    echo "[dry-run] Validation passed. No network changes were made."
    exit 0
fi

# Require root for utun, route, and networksetup
if [[ "$(id -u)" -ne 0 ]]; then
    die "utun transparent proxy requires root privileges (please run with sudo)"
fi

if [[ -f "${STATE_FILE}" ]]; then
    echo "Warning: leftover state file detected (${STATE_FILE}). Restoring previous state first..."
    restore_from_state_file
fi

# Resolve physical default gateway & network interface BEFORE changing routes
ROUTE_INFO="$(/sbin/route -n get default 2>/dev/null || true)"
ORIG_GW="$(printf '%s\n' "${ROUTE_INFO}" | awk '/gateway:/{print $2; exit}')"
PHYS_IF="$(printf '%s\n' "${ROUTE_INFO}" | awk '/interface:/{print $2; exit}')"

if [[ -z "${ORIG_GW}" || -z "${PHYS_IF}" ]]; then
    die "could not detect macOS default IPv4 gateway/interface (is Wi-Fi / Ethernet connected?)"
fi

if [[ -n "${NET_SERVICE}" ]]; then
    RESOLVED_SERVICE="${NET_SERVICE}"
else
    RESOLVED_SERVICE="$(detect_service_for_iface "${PHYS_IF}")"
fi

# Resolve remote Shadowsocks server IP(s) BEFORE altering routes/DNS
if ! resolve_server_ips "${SERVER_HOST}"; then
    die "failed to resolve remote server '${SERVER_HOST}' to an IP address"
fi

# Pick a concrete IP for ss-local so ss-local never needs DNS inside TUN (prevents DNS deadlock)
RESOLVED_SERVER_IP=""
if [[ "${IPV6_FIRST}" -eq 1 && ${#SERVER_IPV6S[@]} -gt 0 ]]; then
    RESOLVED_SERVER_IP="${SERVER_IPV6S[0]}"
elif [[ ${#SERVER_IPV4S[@]} -gt 0 ]]; then
    RESOLVED_SERVER_IP="${SERVER_IPV4S[0]}"
elif [[ ${#SERVER_IPV6S[@]} -gt 0 ]]; then
    RESOLVED_SERVER_IP="${SERVER_IPV6S[0]}"
else
    RESOLVED_SERVER_IP="${SERVER_HOST}"
fi

if [[ -z "${TUN_DEV}" ]]; then
    TUN_DEV="$(pick_free_utun)" || die "could not find an available utun interface"
fi

# Cleanup handler (runs once on EXIT / INT / TERM / HUP)
cleanup() {
    if [[ "${CLEANED_UP}" -eq 1 ]]; then
        return
    fi
    CLEANED_UP=1
    echo ""
    echo "==> Stopping macOS utun transparent proxy and restoring network..."

    if [[ -n "${TUN_PID}" ]] && kill -0 "${TUN_PID}" 2>/dev/null; then
        kill -TERM "${TUN_PID}" 2>/dev/null || true
        local waited=0
        while kill -0 "${TUN_PID}" 2>/dev/null && [[ "${waited}" -lt 25 ]]; do
            sleep 0.2
            waited=$((waited + 1))
        done
        if kill -0 "${TUN_PID}" 2>/dev/null; then
            kill -KILL "${TUN_PID}" 2>/dev/null || true
        fi
        wait "${TUN_PID}" 2>/dev/null || true
    fi

    if [[ -n "${SS_PID}" ]] && kill -0 "${SS_PID}" 2>/dev/null; then
        kill -TERM "${SS_PID}" 2>/dev/null || true
        wait "${SS_PID}" 2>/dev/null || true
    fi

    # Tear down routes (always clean tun2socks routes; also safety-clean split defaults)
    if [[ "${TUN2SOCKS_ROUTES_ADDED}" -eq 1 ]]; then
        /sbin/route -n delete -net 0.0.0.0/1 >/dev/null 2>&1 || true
        /sbin/route -n delete -net 128.0.0.0/1 >/dev/null 2>&1 || true
        /sbin/route -n delete -net 10.0.0.0/8 >/dev/null 2>&1 || true
        /sbin/route -n delete -net 172.16.0.0/12 >/dev/null 2>&1 || true
        /sbin/route -n delete -net 192.168.0.0/16 >/dev/null 2>&1 || true
        if [[ ${#SERVER_IPV4S[@]} -gt 0 ]]; then
            local sip
            for sip in "${SERVER_IPV4S[@]}"; do
                /sbin/route -n delete -host "${sip}" >/dev/null 2>&1 || true
            done
        fi
        if [[ ${#EXTRA_BYPASS[@]} -gt 0 ]]; then
            local bp
            for bp in "${EXTRA_BYPASS[@]}"; do
                if [[ "${bp}" == */* ]]; then
                    /sbin/route -n delete -net "${bp}" >/dev/null 2>&1 || true
                else
                    /sbin/route -n delete -host "${bp}" >/dev/null 2>&1 || true
                fi
            done
        fi
    fi

    # Restore DNS
    if [[ "${DNS_CHANGED}" -eq 1 && -n "${RESOLVED_SERVICE}" ]]; then
        if [[ -z "${ORIG_DNS_STR}" || "${ORIG_DNS_STR}" == "empty" ]]; then
            /usr/sbin/networksetup -setdnsservers "${RESOLVED_SERVICE}" empty >/dev/null 2>&1 || true
        else
            # shellcheck disable=SC2086
            /usr/sbin/networksetup -setdnsservers "${RESOLVED_SERVICE}" ${ORIG_DNS_STR} >/dev/null 2>&1 || true
        fi
        echo "    Restored DNS on '${RESOLVED_SERVICE}': ${ORIG_DNS_STR:-empty}"
    fi

    # Restore IPv6
    if [[ "${IPV6_CHANGED}" -eq 1 && -n "${RESOLVED_SERVICE}" ]]; then
        /usr/sbin/networksetup -setv6automatic "${RESOLVED_SERVICE}" >/dev/null 2>&1 || true
        echo "    Restored IPv6 (Automatic) on '${RESOLVED_SERVICE}'"
    fi

    flush_macos_dns
    rm -f "${STATE_FILE}"
    echo "==> Done. macOS network restored cleanly."
}

trap cleanup EXIT INT TERM HUP

# 1. Start or verify local ss-local (TCP + UDP, NO system proxy so it won't conflict with TUN)
if [[ "${ATTACH_ONLY}" -eq 0 ]]; then
    SS_ARGS=()
    if [[ -n "${CONFIG_FILE}" ]]; then
        SS_ARGS+=(-c "${CONFIG_FILE}")
    fi
    # Pass pre-resolved numeric IP so ss-local performs zero DNS queries after TUN routes go up
    SS_ARGS+=(-s "${RESOLVED_SERVER_IP}")
    if [[ -n "${SERVER_PORT}" ]]; then
        SS_ARGS+=(-p "${SERVER_PORT}")
    fi
    if [[ -n "${PASSWORD}" ]]; then
        SS_ARGS+=(-k "${PASSWORD}")
    fi
    if [[ -n "${METHOD}" ]]; then
        SS_ARGS+=(-m "${METHOD}")
    fi
    if [[ -n "${TIMEOUT_ARG}" ]]; then
        SS_ARGS+=(-t "${TIMEOUT_ARG}")
    fi
    if [[ "${IPV6_FIRST}" -eq 1 ]]; then
        SS_ARGS+=(-6)
    fi
    if [[ "${VERBOSE}" -eq 1 ]]; then
        SS_ARGS+=(-v)
    fi
    # Force local loopback + UDP + no system proxy (TUN handles routing cleanly)
    SS_ARGS+=(-b "127.0.0.1" -l "${LOCAL_PORT}" -u --no-sys-proxy)

    echo "==> [1/4] Starting ss-local on 127.0.0.1:${LOCAL_PORT} (TCP+UDP)..."
    "${RESOLVED_SS}" "${SS_ARGS[@]}" &
    SS_PID=$!

    ready=0
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
        if ! kill -0 "${SS_PID}" 2>/dev/null; then
            die "ss-local exited unexpectedly during startup (check config/PSK/port)"
        fi
        if /usr/bin/nc -z 127.0.0.1 "${LOCAL_PORT}" >/dev/null 2>&1; then
            ready=1
            break
        fi
        sleep 0.2
    done
    if [[ "${ready}" -ne 1 ]]; then
        die "timed out waiting for ss-local to listen on 127.0.0.1:${LOCAL_PORT}"
    fi
else
    echo "==> [1/4] Checking existing ss-local on 127.0.0.1:${LOCAL_PORT}..."
    if ! /usr/bin/nc -z 127.0.0.1 "${LOCAL_PORT}" >/dev/null 2>&1; then
        die "no listener found on 127.0.0.1:${LOCAL_PORT} (start ss-local with -u first, or omit --attach)"
    fi
fi

# 2. Ensure macOS Wi-Fi System Proxy is OFF (avoid double-proxying / conflicts with TUN)
/usr/sbin/networksetup -setsocksfirewallproxystate "${RESOLVED_SERVICE}" off >/dev/null 2>&1 || true
/usr/sbin/networksetup -setwebproxystate "${RESOLVED_SERVICE}" off >/dev/null 2>&1 || true
/usr/sbin/networksetup -setsecurewebproxystate "${RESOLVED_SERVICE}" off >/dev/null 2>&1 || true

# 3. Backup & configure macOS Wi-Fi DNS + IPv6 leak protection
DNS_OUT="$(/usr/sbin/networksetup -getdnsservers "${RESOLVED_SERVICE}" 2>/dev/null || true)"
if printf '%s\n' "${DNS_OUT}" | grep -qi "aren't any DNS"; then
    ORIG_DNS_STR="empty"
else
    ORIG_DNS_STR="$(printf '%s\n' "${DNS_OUT}" | tr '\n' ' ' | sed 's/[[:space:]]*$//')"
fi

# Check whether Wi-Fi currently has IPv6 Automatic enabled
SVC_INFO="$(/usr/sbin/networksetup -getinfo "${RESOLVED_SERVICE}" 2>/dev/null || true)"
HAS_V6_AUTO=0
if printf '%s\n' "${SVC_INFO}" | grep -q "^IPv6: Automatic"; then
    HAS_V6_AUTO=1
fi

# Save recovery state BEFORE mutating network settings
save_state() {
    local srv_v4_joined=""
    if [[ ${#SERVER_IPV4S[@]} -gt 0 ]]; then
        srv_v4_joined="${SERVER_IPV4S[*]}"
    fi
    local extra_joined=""
    if [[ ${#EXTRA_BYPASS[@]} -gt 0 ]]; then
        extra_joined="${EXTRA_BYPASS[*]}"
    fi
    umask 077
    cat > "${STATE_FILE}" <<EOF
SAVED_SERVICE=$(sh_quote "${RESOLVED_SERVICE}")
SAVED_ORIG_DNS=$(sh_quote "${ORIG_DNS_STR}")
SAVED_DNS_CHANGED=${DNS_CHANGED}
SAVED_IPV6_CHANGED=${IPV6_CHANGED}
SAVED_ORIG_GW=$(sh_quote "${ORIG_GW}")
SAVED_PHYS_IF=$(sh_quote "${PHYS_IF}")
SAVED_TUN_DEV=$(sh_quote "${TUN_DEV}")
SAVED_SERVER_IPV4S=$(sh_quote "${srv_v4_joined}")
SAVED_LAN_ROUTES=$(sh_quote "10.0.0.0/8 172.16.0.0/12 192.168.0.0/16")
SAVED_EXTRA_BYPASS=$(sh_quote "${extra_joined}")
EOF
}

echo "==> [2/4] Configuring macOS DNS & IPv6 on '${RESOLVED_SERVICE}' (${PHYS_IF}, gw ${ORIG_GW})..."
if [[ "${DNS_SERVERS_RAW}" != "keep" ]]; then
    DNS_LIST=()
    IFS=',' read -r -a RAW_DNS_ARR <<< "${DNS_SERVERS_RAW}"
    for d in "${RAW_DNS_ARR[@]}"; do
        d="${d//[[:space:]]/}"
        [[ -n "${d}" ]] && DNS_LIST+=("${d}")
    done
    if [[ ${#DNS_LIST[@]} -gt 0 ]]; then
        /usr/sbin/networksetup -setdnsservers "${RESOLVED_SERVICE}" "${DNS_LIST[@]}"
        DNS_CHANGED=1
        echo "    DNS set to: ${DNS_LIST[*]} (saved original: ${ORIG_DNS_STR})"
    fi
fi

# If remote server is IPv4 and Wi-Fi has native IPv6, switch Wi-Fi IPv6 to link-local
# so apps like Gemini.app don't bypass IPv4 utun over ISP IPv6 (Happy Eyeballs)
if [[ "${KEEP_IPV6}" -eq 0 && ${#SERVER_IPV4S[@]} -gt 0 && ${#SERVER_IPV6S[@]} -eq 0 && "${HAS_V6_AUTO}" -eq 1 ]]; then
    if /usr/sbin/networksetup -setv6linklocal "${RESOLVED_SERVICE}" >/dev/null 2>&1; then
        IPV6_CHANGED=1
        echo "    Temporarily switched Wi-Fi IPv6 to link-local (prevents direct IPv6 bypass; restored on exit)"
    fi
fi

save_state
flush_macos_dns

# 4. Launch TUN engine & establish routes
echo "==> [3/4] Starting TUN engine (${ENGINE_USED} on ${TUN_DEV})..."
if [[ ${#SERVER_IPV4S[@]} -gt 0 ]]; then
    echo "    Bypassing remote ss-server IP(s): ${SERVER_IPV4S[*]}"
fi

if [[ "${ENGINE_USED}" == "tun2proxy" ]]; then
    T2P_ARGS=(
        --setup
        --tun "${TUN_DEV}"
        --proxy "socks5://127.0.0.1:${LOCAL_PORT}"
        --dns "${DNS_STRATEGY}"
    )
    if [[ ${#SERVER_IPV4S[@]} -gt 0 ]]; then
        for sip in "${SERVER_IPV4S[@]}"; do
            T2P_ARGS+=(--bypass "${sip}")
        done
    fi
    # Keep LAN subnets & user-specified CIDRs direct (localhost 127.0.0.0/8 is always direct)
    T2P_ARGS+=(
        --bypass "10.0.0.0/8"
        --bypass "172.16.0.0/12"
        --bypass "192.168.0.0/16"
    )
    if [[ ${#EXTRA_BYPASS[@]} -gt 0 ]]; then
        for bp in "${EXTRA_BYPASS[@]}"; do
            T2P_ARGS+=(--bypass "${bp}")
        done
    fi
    if [[ "${VERBOSE}" -eq 1 ]]; then
        T2P_ARGS+=(-v debug)
    else
        T2P_ARGS+=(-v info)
    fi

    "${TUN_BIN}" "${T2P_ARGS[@]}" &
    TUN_PID=$!

    sleep 1
    if ! kill -0 "${TUN_PID}" 2>/dev/null; then
        die "tun2proxy exited unexpectedly (run with -v to see debug output)"
    fi
else
    # xjasonlyu/tun2socks engine
    T2S_ARGS=(
        -device "${TUN_DEV}"
        -proxy "socks5://127.0.0.1:${LOCAL_PORT}"
        -interface "${PHYS_IF}"
    )
    if [[ "${VERBOSE}" -eq 1 ]]; then
        T2S_ARGS+=(-loglevel debug)
    else
        T2S_ARGS+=(-loglevel info)
    fi

    "${TUN_BIN}" "${T2S_ARGS[@]}" &
    TUN_PID=$!

    tun_ready=0
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
        if ! kill -0 "${TUN_PID}" 2>/dev/null; then
            die "tun2socks exited unexpectedly"
        fi
        if /sbin/ifconfig "${TUN_DEV}" >/dev/null 2>&1; then
            tun_ready=1
            break
        fi
        sleep 0.25
    done
    if [[ "${tun_ready}" -ne 1 ]]; then
        die "timed out waiting for interface ${TUN_DEV}"
    fi

    /sbin/ifconfig "${TUN_DEV}" 198.18.0.1 198.18.0.2 netmask 255.254.0.0 mtu 1500 up

    TUN2SOCKS_ROUTES_ADDED=1
    if [[ ${#SERVER_IPV4S[@]} -gt 0 ]]; then
        for sip in "${SERVER_IPV4S[@]}"; do
            /sbin/route -n add -host "${sip}" "${ORIG_GW}" >/dev/null
        done
    fi
    /sbin/route -n add -net 10.0.0.0/8 "${ORIG_GW}" >/dev/null 2>&1 || true
    /sbin/route -n add -net 172.16.0.0/12 "${ORIG_GW}" >/dev/null 2>&1 || true
    /sbin/route -n add -net 192.168.0.0/16 "${ORIG_GW}" >/dev/null 2>&1 || true
    if [[ ${#EXTRA_BYPASS[@]} -gt 0 ]]; then
        for bp in "${EXTRA_BYPASS[@]}"; do
            if [[ "${bp}" == */* ]]; then
                /sbin/route -n add -net "${bp}" "${ORIG_GW}" >/dev/null 2>&1 || true
            else
                /sbin/route -n add -host "${bp}" "${ORIG_GW}" >/dev/null 2>&1 || true
            fi
        done
    fi
    /sbin/route -n add -net 0.0.0.0/1 198.18.0.2 >/dev/null
    /sbin/route -n add -net 128.0.0.0/1 198.18.0.2 >/dev/null
fi

flush_macos_dns

echo ""
echo "==> [4/4] macOS utun transparent proxy is ACTIVE!"
echo "    Interface: ${TUN_DEV} (${ENGINE_USED})"
echo "    Upstream:  127.0.0.1:${LOCAL_PORT} -> ${SERVER_HOST}"
echo "    Service:   ${RESOLVED_SERVICE} (${PHYS_IF})"
echo "    Note:      Quit (Cmd+Q) and reopen Gemini.app if it was already open."
echo "    Press Ctrl+C to stop and automatically restore all macOS network settings."
echo ""

# Wait until either TUN engine or ss-local exits
while true; do
    if ! kill -0 "${TUN_PID}" 2>/dev/null; then
        echo "TUN engine (${ENGINE_USED}) exited."
        break
    fi
    if [[ -n "${SS_PID}" ]] && ! kill -0 "${SS_PID}" 2>/dev/null; then
        echo "ss-local exited."
        break
    fi
    sleep 1
done
