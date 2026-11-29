#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Defaults
BIN_SRC=""
SERVICE_SRC=""
CONFIG_SRC=""
PORTS_RAW="8388"
METHOD="2022-blake3-aes-256-gcm"
MODE="tcp_and_udp"
BIND_ADDR="::"
TIMEOUT="300"
IPV6_FIRST="false"
FORCE_CONFIG=0
OPEN_FIREWALL=0
NO_START=0
UNINSTALL=0
USER_SET_GEN_OPTS=0

BIN_DST="/usr/local/bin/ss-server"
CONF_DIR="/etc/shadowsocks"
CONF_DST="${CONF_DIR}/config.json"
SERVICE_DST="/etc/systemd/system/ss-server.service"

usage() {
    cat <<'EOF'
Usage:
  sudo bash install-debian13.sh [options]
  sudo bash install-debian13.sh <binary-path> <service-path> [options]

Run directly on a Debian 13 (x86_64) server after uploading:
  - ss-server-linux-x86_64
  - ss-server.service
  - install-debian13.sh
  - (optional) custom config JSON file (e.g. config.multiport.example.json)

Options:
  --bin <path>           Path to ss-server Linux x86_64 binary
                         (default: auto-search script dir / current dir)
  --service <path>       Path to ss-server.service unit file
                         (default: auto-search script dir / current dir)
  --config <path>        Install a custom JSON config to /etc/shadowsocks/config.json
                         (backs up existing config; supports single-port, port_password, servers[])
  --ports <p1,p2,...>    Comma-separated listen port(s) for auto-generated config
                         (default: 8388; multiple ports use single-process port_password mode)
  --method <cipher>      Cipher for auto-generated config (default: 2022-blake3-aes-256-gcm)
                         SIP022:    2022-blake3-aes-128-gcm, 2022-blake3-aes-256-gcm,
                                    2022-blake3-chacha20-poly1305
                         AEAD-2017: aes-128-gcm, aes-192-gcm, aes-256-gcm,
                                    chacha20-ietf-poly1305
  --mode <mode>          Relay mode: tcp_and_udp | tcp_only | udp_only (default: tcp_and_udp)
  --server <addr>        Bind address (default: :: for IPv4+IPv6 dual-stack)
  --timeout <seconds>    Idle connection timeout in seconds (default: 300)
  --ipv6-first           Set "ipv6_first": true in auto-generated config
  --force-config         Overwrite existing /etc/shadowsocks/config.json (creates .bak backup)
  --open-firewall        Allow configured port(s) in ufw if ufw is installed and active
  --no-start             Install files without starting/restarting systemd service
  --uninstall            Stop & remove systemd service and binary (keeps /etc/shadowsocks)
  -h, --help             Show this help message

Examples:
  # 1. Single-port install (or upgrade binary + systemd while keeping existing config.json)
  sudo bash install-debian13.sh

  # 2. Multi-port install (auto-generate unique SIP022 PSK per port + open ufw)
  sudo bash install-debian13.sh --ports 8388,8389,8390 --force-config --open-firewall

  # 3. Install with a custom uploaded multi-port config JSON
  sudo bash install-debian13.sh --config ./config.multiport.example.json --open-firewall

  # 4. Uninstall service and binary
  sudo bash install-debian13.sh --uninstall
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

# Support legacy positional invocation: install-debian13.sh <bin> <service>
if [[ $# -ge 1 && "${1}" != -* ]]; then
    BIN_SRC="$1"
    shift
    if [[ $# -ge 1 && "${1}" != -* ]]; then
        SERVICE_SRC="$1"
        shift
    fi
fi

while [[ $# -gt 0 ]]; do
    case "$1" in
        --bin)
            require_arg "$1" "${2:-}"
            BIN_SRC="$2"
            shift 2
            ;;
        --service)
            require_arg "$1" "${2:-}"
            SERVICE_SRC="$2"
            shift 2
            ;;
        --config)
            require_arg "$1" "${2:-}"
            CONFIG_SRC="$2"
            shift 2
            ;;
        --ports)
            require_arg "$1" "${2:-}"
            PORTS_RAW="$2"
            USER_SET_GEN_OPTS=1
            shift 2
            ;;
        --method)
            require_arg "$1" "${2:-}"
            METHOD="$2"
            USER_SET_GEN_OPTS=1
            shift 2
            ;;
        --mode)
            require_arg "$1" "${2:-}"
            MODE="$2"
            USER_SET_GEN_OPTS=1
            shift 2
            ;;
        --server)
            require_arg "$1" "${2:-}"
            BIND_ADDR="$2"
            USER_SET_GEN_OPTS=1
            shift 2
            ;;
        --timeout)
            require_arg "$1" "${2:-}"
            TIMEOUT="$2"
            USER_SET_GEN_OPTS=1
            shift 2
            ;;
        --ipv6-first)
            IPV6_FIRST="true"
            USER_SET_GEN_OPTS=1
            shift
            ;;
        --force-config)
            FORCE_CONFIG=1
            shift
            ;;
        --open-firewall)
            OPEN_FIREWALL=1
            shift
            ;;
        --no-start)
            NO_START=1
            shift
            ;;
        --uninstall)
            UNINSTALL=1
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

# Root & OS checks
if [[ "$(id -u)" -ne 0 ]]; then
    die "please run as root (e.g. sudo bash $0)"
fi

if [[ "$(uname -s)" != "Linux" ]]; then
    die "expected Linux host, got $(uname -s)"
fi

# Uninstall mode
if [[ "${UNINSTALL}" -eq 1 ]]; then
    if command -v systemctl >/dev/null 2>&1; then
        systemctl stop ss-server.service >/dev/null 2>&1 || true
        systemctl disable ss-server.service >/dev/null 2>&1 || true
    fi
    rm -f "${SERVICE_DST}" "${BIN_DST}"
    if command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload >/dev/null 2>&1 || true
    fi
    echo "Uninstalled ${SERVICE_DST} and ${BIN_DST}."
    if [[ -d "${CONF_DIR}" ]]; then
        echo "Preserved config directory: ${CONF_DIR}"
        echo "To remove configs and system user as well, run:"
        echo "  sudo rm -rf ${CONF_DIR} && sudo userdel shadowsocks"
    fi
    exit 0
fi

if [[ "$(uname -m)" != "x86_64" ]]; then
    die "expected x86_64 architecture, got $(uname -m)"
fi

# Reject conflicting --config with auto-generation flags
if [[ -n "${CONFIG_SRC}" && "${USER_SET_GEN_OPTS}" -eq 1 ]]; then
    die "cannot combine --config with auto-generation options (--ports, --method, --mode, --server, --timeout, --ipv6-first)"
fi

# Resolve default source paths (script dir -> cwd -> ../dist)
if [[ -z "${BIN_SRC}" ]]; then
    if [[ -f "${SCRIPT_DIR}/ss-server-linux-x86_64" ]]; then
        BIN_SRC="${SCRIPT_DIR}/ss-server-linux-x86_64"
    elif [[ -f "./ss-server-linux-x86_64" ]]; then
        BIN_SRC="./ss-server-linux-x86_64"
    elif [[ -f "${SCRIPT_DIR}/../dist/ss-server-linux-x86_64" ]]; then
        BIN_SRC="${SCRIPT_DIR}/../dist/ss-server-linux-x86_64"
    else
        BIN_SRC="${SCRIPT_DIR}/ss-server-linux-x86_64"
    fi
fi

if [[ -z "${SERVICE_SRC}" ]]; then
    if [[ -f "${SCRIPT_DIR}/ss-server.service" ]]; then
        SERVICE_SRC="${SCRIPT_DIR}/ss-server.service"
    elif [[ -f "./ss-server.service" ]]; then
        SERVICE_SRC="./ss-server.service"
    else
        SERVICE_SRC="${SCRIPT_DIR}/ss-server.service"
    fi
fi

[[ -f "${BIN_SRC}" ]] || die "binary not found at '${BIN_SRC}' (pass --bin <path>)"
[[ -f "${SERVICE_SRC}" ]] || die "systemd unit file not found at '${SERVICE_SRC}' (pass --service <path>)"
if [[ -n "${CONFIG_SRC}" ]]; then
    [[ -f "${CONFIG_SRC}" ]] || die "config file not found at '${CONFIG_SRC}'"
    [[ -s "${CONFIG_SRC}" ]] || die "config file '${CONFIG_SRC}' is empty"
fi

# Verify binary is an ELF 64-bit little-endian x86_64 executable (catches accidentally uploaded macOS Mach-O)
ELF_HDR="$(od -An -tx1 -N 20 "${BIN_SRC}" 2>/dev/null | tr -d ' \t\r\n')"
if [[ "${ELF_HDR:0:12}" != "7f454c460201" || "${ELF_HDR:36:4}" != "3e00" ]]; then
    die "'${BIN_SRC}' is not a Linux x86_64 ELF executable (did you upload the macOS binary by mistake?)"
fi

# Validate cipher & determine PSK byte length
PSK_BYTES=0
case "${METHOD}" in
    2022-blake3-aes-128-gcm)
        PSK_BYTES=16
        ;;
    2022-blake3-aes-256-gcm|2022-blake3-chacha20-poly1305)
        PSK_BYTES=32
        ;;
    aes-128-gcm|aes-192-gcm|aes-256-gcm|chacha20-ietf-poly1305)
        PSK_BYTES=24
        ;;
    *)
        die "unsupported cipher method '${METHOD}'"
        ;;
esac

case "${MODE}" in
    tcp_and_udp|tcp_only|udp_only)
        ;;
    *)
        die "invalid mode '${MODE}' (expected tcp_and_udp, tcp_only, or udp_only)"
        ;;
esac

if ! [[ "${TIMEOUT}" =~ ^[0-9]+$ ]] || [[ "${TIMEOUT}" -lt 1 || "${TIMEOUT}" -gt 86400 ]]; then
    die "invalid timeout '${TIMEOUT}' (expected integer 1..86400)"
fi

if [[ "${BIND_ADDR}" == *\"* || "${BIND_ADDR}" == *\\* || "${BIND_ADDR}" == *$'\n'* ]]; then
    die "invalid bind address '${BIND_ADDR}'"
fi

# Parse and validate comma-separated ports
PORTS_ARR=()
IFS=',' read -r -a RAW_PORT_ITEMS <<< "${PORTS_RAW}"
for raw_p in "${RAW_PORT_ITEMS[@]}"; do
    p="${raw_p//[[:space:]]/}"
    [[ -n "${p}" ]] || continue
    if ! [[ "${p}" =~ ^[0-9]+$ ]] || [[ "${p}" -lt 1 || "${p}" -gt 65535 ]]; then
        die "invalid port '${p}' in --ports '${PORTS_RAW}' (expected 1..65535)"
    fi
    if [[ ${#PORTS_ARR[@]} -gt 0 ]]; then
        for existing in "${PORTS_ARR[@]}"; do
            if [[ "${existing}" == "${p}" ]]; then
                die "duplicate port '${p}' in --ports '${PORTS_RAW}'"
            fi
        done
    fi
    PORTS_ARR+=("${p}")
done

if [[ ${#PORTS_ARR[@]} -eq 0 ]]; then
    die "no valid port specified in --ports '${PORTS_RAW}'"
fi

generate_psk() {
    local nbytes="$1"
    if command -v openssl >/dev/null 2>&1; then
        openssl rand -base64 "${nbytes}" | tr -d '\r\n'
    else
        head -c "${nbytes}" /dev/urandom | base64 | tr -d '\r\n'
    fi
}

encode_ss_uri() {
    local method="$1"
    local psk="$2"
    local port="$3"
    local userinfo
    userinfo="$(printf '%s:%s' "${method}" "${psk}" | base64 | tr -d '\r\n' | tr '+/' '-_' | tr -d '=')"
    printf 'ss://%s@<SERVER_IP>:%s#ss-%s' "${userinfo}" "${port}" "${port}"
}

extract_ports_from_config() {
    local cfg="$1"
    awk '
        /"port_password"[ \t]*:/ { in_pp = 1 }
        in_pp {
            line = $0
            while (match(line, /"[0-9]+"[ \t]*:/)) {
                tok = substr(line, RSTART + 1, RLENGTH - 1)
                sub(/".*/, "", tok)
                p = tok + 0
                if (p >= 1 && p <= 65535 && !seen[p]++) print p
                line = substr(line, RSTART + RLENGTH)
            }
            if ($0 ~ /\}/) in_pp = 0
        }
        /"server_port"[ \t]*:/ {
            line = $0
            if (match(line, /"server_port"[ \t]*:[ \t]*[0-9]+/)) {
                tok = substr(line, RSTART, RLENGTH)
                sub(/.*:[ \t]*/, "", tok)
                p = tok + 0
                if (p >= 1 && p <= 65535 && !seen[p]++) print p
            }
        }
    ' "${cfg}"
}

# 1. Create dedicated unprivileged system user if absent
if ! id -u shadowsocks >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin shadowsocks
    echo "[1/5] Created system user: shadowsocks"
else
    echo "[1/5] System user 'shadowsocks' already exists"
fi

# 2. Install binary & verify shared library dependencies
install -m 0755 -o root -g root "${BIN_SRC}" "${BIN_DST}"
if command -v ldd >/dev/null 2>&1; then
    LDD_OUT="$(ldd "${BIN_DST}" 2>&1 || true)"
    if printf '%s\n' "${LDD_OUT}" | grep -q "not found"; then
        echo "${LDD_OUT}" >&2
        die "missing shared library dependency for '${BIN_DST}' (Debian 13 requires libssl3t64 / libcrypto.so.3)"
    fi
fi
echo "[2/5] Installed binary: ${BIN_DST}"

# 3. Install or preserve /etc/shadowsocks/config.json
install -d -m 0750 -o root -g shadowsocks "${CONF_DIR}"
BACKUP_PATH=""
CONFIG_ACTION=""
GENERATED_PSKS=()
TMP_CONF=""

cleanup_tmp_conf() {
    if [[ -n "${TMP_CONF}" && -f "${TMP_CONF}" ]]; then
        rm -f "${TMP_CONF}"
    fi
}
trap cleanup_tmp_conf EXIT

backup_existing_config() {
    if [[ -f "${CONF_DST}" ]]; then
        BACKUP_PATH="${CONF_DST}.bak.$(date +%Y%m%d%H%M%S)"
        cp -a "${CONF_DST}" "${BACKUP_PATH}"
        chown root:shadowsocks "${BACKUP_PATH}"
        chmod 0640 "${BACKUP_PATH}"
        echo "      Backed up previous config to: ${BACKUP_PATH}"
    fi
}

if [[ -n "${CONFIG_SRC}" ]]; then
    backup_existing_config
    install -m 0640 -o root -g shadowsocks "${CONFIG_SRC}" "${CONF_DST}"
    CONFIG_ACTION="installed_custom"
    echo "[3/5] Installed custom config: ${CONF_DST}"
elif [[ ! -f "${CONF_DST}" || "${FORCE_CONFIG}" -eq 1 ]]; then
    backup_existing_config
    TMP_CONF="$(mktemp "${CONF_DIR}/.config.json.XXXXXX")"
    chmod 0600 "${TMP_CONF}"

    if [[ ${#PORTS_ARR[@]} -eq 1 ]]; then
        psk="$(generate_psk "${PSK_BYTES}")"
        GENERATED_PSKS+=("${psk}")
        cat > "${TMP_CONF}" <<EOF
{
    "server": "${BIND_ADDR}",
    "server_port": ${PORTS_ARR[0]},
    "password": "${psk}",
    "method": "${METHOD}",
    "timeout": ${TIMEOUT},
    "mode": "${MODE}",
    "ipv6_first": ${IPV6_FIRST},
    "max_conns": 4096,
    "dns_workers": 4
}
EOF
    else
        {
            cat <<EOF
{
    "server": "${BIND_ADDR}",
    "method": "${METHOD}",
    "timeout": ${TIMEOUT},
    "mode": "${MODE}",
    "ipv6_first": ${IPV6_FIRST},
    "max_conns": 4096,
    "dns_workers": 4,
    "port_password": {
EOF
            total="${#PORTS_ARR[@]}"
            idx=0
            for p in "${PORTS_ARR[@]}"; do
                idx=$((idx + 1))
                psk="$(generate_psk "${PSK_BYTES}")"
                GENERATED_PSKS+=("${psk}")
                if [[ "${idx}" -lt "${total}" ]]; then
                    printf '        "%s": "%s",\n' "${p}" "${psk}"
                else
                    printf '        "%s": "%s"\n' "${p}" "${psk}"
                fi
            done
            cat <<'EOF'
    }
}
EOF
        } > "${TMP_CONF}"
    fi

    chown root:shadowsocks "${TMP_CONF}"
    chmod 0640 "${TMP_CONF}"
    mv -f "${TMP_CONF}" "${CONF_DST}"
    TMP_CONF=""
    CONFIG_ACTION="generated"
    echo "[3/5] Generated config (${#PORTS_ARR[@]} port(s)): ${CONF_DST}"
else
    chown root:shadowsocks "${CONF_DST}"
    chmod 0640 "${CONF_DST}"
    CONFIG_ACTION="preserved"
    echo "[3/5] Preserved existing config: ${CONF_DST}"
    if [[ "${USER_SET_GEN_OPTS}" -eq 1 ]]; then
        echo "      WARNING: --ports/--method/--mode/--server/--timeout/--ipv6-first were ignored"
        echo "               because ${CONF_DST} already exists. Pass --force-config to overwrite."
    fi
fi

# 4. Install and restart systemd service
install -m 0644 -o root -g root "${SERVICE_SRC}" "${SERVICE_DST}"
echo "[4/5] Installed systemd unit: ${SERVICE_DST}"

if [[ "${NO_START}" -eq 0 ]]; then
    if ! command -v systemctl >/dev/null 2>&1; then
        die "systemctl not found; cannot enable/start ss-server.service"
    fi
    systemctl daemon-reload
    systemctl enable ss-server.service >/dev/null 2>&1 || systemctl enable ss-server.service
    systemctl restart ss-server.service
    sleep 1

    if ! systemctl is-active --quiet ss-server.service; then
        echo "" >&2
        echo "Error: ss-server.service failed to stay active. Recent logs:" >&2
        journalctl -u ss-server.service -n 40 --no-pager >&2 || true
        if [[ -n "${BACKUP_PATH}" ]]; then
            echo "" >&2
            echo "Hint: restore previous config with:" >&2
            echo "  sudo cp -a ${BACKUP_PATH} ${CONF_DST} && sudo systemctl restart ss-server" >&2
        fi
        exit 1
    fi
    echo "[5/5] Service ss-server.service is active and enabled on boot"
else
    echo "[5/5] Skipped starting systemd service (--no-start)"
fi

# Optional firewall configuration
if [[ "${OPEN_FIREWALL}" -eq 1 ]]; then
    FW_PORTS=()
    if [[ "${CONFIG_ACTION}" == "generated" ]]; then
        FW_PORTS=("${PORTS_ARR[@]}")
    else
        while IFS= read -r extracted_p; do
            [[ -n "${extracted_p}" ]] && FW_PORTS+=("${extracted_p}")
        done < <(extract_ports_from_config "${CONF_DST}")
    fi

    if [[ ${#FW_PORTS[@]} -gt 0 ]]; then
        if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
            echo ""
            echo "Configuring ufw firewall rules:"
            for fp in "${FW_PORTS[@]}"; do
                if [[ "${CONFIG_ACTION}" == "generated" && "${MODE}" == "tcp_only" ]]; then
                    ufw allow "${fp}/tcp" comment "ss-server" >/dev/null
                    echo "  ufw allow ${fp}/tcp"
                elif [[ "${CONFIG_ACTION}" == "generated" && "${MODE}" == "udp_only" ]]; then
                    ufw allow "${fp}/udp" comment "ss-server" >/dev/null
                    echo "  ufw allow ${fp}/udp"
                else
                    ufw allow "${fp}/tcp" comment "ss-server" >/dev/null
                    ufw allow "${fp}/udp" comment "ss-server" >/dev/null
                    echo "  ufw allow ${fp}/tcp + ${fp}/udp"
                fi
            done
        else
            echo ""
            echo "Note: ufw is not active; please ensure port(s) [${FW_PORTS[*]}] are open in your firewall / cloud security group."
        fi
    fi
fi

# Summary output
echo ""
echo "============================================================"
echo " Shadowsocks C23 Server Deployment Summary"
echo "============================================================"
echo "Binary:   ${BIN_DST}"
echo "Config:   ${CONF_DST} (${CONFIG_ACTION})"
echo "Service:  ${SERVICE_DST}"
if [[ -n "${BACKUP_PATH}" ]]; then
    echo "Backup:   ${BACKUP_PATH}"
fi

if [[ "${CONFIG_ACTION}" == "generated" ]]; then
    echo "Bind:     ${BIND_ADDR}"
    echo "Method:   ${METHOD}"
    echo "Mode:     ${MODE}"
    echo "IPv6 1st: ${IPV6_FIRST}"
    echo ""
    echo "Configured Port(s) & PSK(s):"
    idx=0
    for p in "${PORTS_ARR[@]}"; do
        psk="${GENERATED_PSKS[${idx}]}"
        uri="$(encode_ss_uri "${METHOD}" "${psk}" "${p}")"
        echo "  - Port ${p}:"
        echo "      PSK: ${psk}"
        echo "      URI: ${uri}"
        idx=$((idx + 1))
    done
    echo ""
    echo "  (Replace <SERVER_IP> with your server IPv4 address or [IPv6] address)"
fi

if [[ "${NO_START}" -eq 0 ]]; then
    if command -v ss >/dev/null 2>&1; then
        echo ""
        echo "Listening sockets:"
        ss -tulnp 2>/dev/null | grep -E "ss-server|Netid" || true
    fi
    echo ""
    systemctl --no-pager --full status ss-server.service || true
fi
