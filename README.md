# shadowsocks-c (C23)

使用标准 **C23 (`-std=c23`)** 编写的高性能 Shadowsocks 服务端（`ss-server`）与命令行客户端（`ss-local`），支持 **SIP022 AEAD-2022 Ciphers** 与经典 **AEAD-2017** 算法，原生支持 **IPv4 / IPv6 双栈**、TCP / UDP 中继、SOCKS5 + HTTP/HTTPS 代理，以及 **macOS / Debian 13 Wi-Fi 系统网络代理命令行一键启停**，同时面向 **macOS** 与 **Debian 13 (Linux x86_64)** 构建。

> 本实现专注于单密钥高速转发，**不包含** SIP023 Extensible Identity Headers（EIH）多用户扩展。

## 特性

- **现代 C23 代码风格**：
  - 原生 `bool`/`true`/`false`、`nullptr`、`static constexpr`、定长底层类型 `enum : uint8_t`、`{}` 零初始化、`[[nodiscard]]` / `[[maybe_unused]]` / `[[fallthrough]]`、`static_assert`、数字分隔符以及 `<stdckdint.h>` 溢出安全算术。
- **SIP022 AEAD-2022 协议**（内置零依赖纯 C23 `BLAKE3` 与 `HChaCha20 / XChaCha20-Poly1305`）：
  - `2022-blake3-aes-128-gcm`（16 字节 Base64 PSK）
  - `2022-blake3-aes-256-gcm`（32 字节 Base64 PSK，默认）
  - `2022-blake3-chacha20-poly1305`（32 字节 Base64 PSK，UDP 采用 24 字节随机 Nonce 的 XChaCha20-Poly1305）
  - 完整实现 `BLAKE3` 会话子密钥派生（`"shadowsocks 2022 session subkey"`）、TCP 请求固定头/可变头/响应固定头（含 `request_salt` 绑定）、±30 秒时间戳校验、0~900 字节随机填充、最大 `0xFFFF`（65,535B）数据块、UDP 会话管理与 2048-bit 滑动窗口防重放。
- **兼容经典 AEAD-2017 算法**：
  - `aes-128-gcm`、`aes-192-gcm`、`aes-256-gcm`、`chacha20-ietf-poly1305`
- **完整 IPv4 / IPv6 支持**：
  - 默认监听 `"::"`（自动设置 `IPV6_V6ONLY=0` 实现 IPv4 + IPv6 单端口双栈监听；若宿主内核禁用了 IPv6 则自动回退 `0.0.0.0`）
  - 支持 IPv4 (`ATYP=0x01`)、域名 (`ATYP=0x03`)、IPv6 (`ATYP=0x04`) 出站，支持 IPv4↔IPv6 跨协议族 TCP 与 UDP 转发
  - 提供 `-6` / `"ipv6_first": true` 选项，在纯 IPv6 或 IPv6 优先网络中优先解析 AAAA 记录
- **高性能非阻塞架构**：
  - macOS 使用 `kqueue`，Debian 13 / Linux 使用 `epoll`，其余 POSIX 回退至 `poll`
  - 异步 DNS 解析线程池（管道唤醒 + 请求取消）、TCP 半关闭（`shutdown(SHUT_WR)`）、双向水位线背压、双缓冲轮转 Bloom Filter 防 Salt 重放（SipHash-2-4）

## 目录结构

```text
shadowsocks-c/
├── Makefile
├── Dockerfile.debian13         # Debian 13 (linux/amd64) GCC 14 C23 编译与测试脚本
├── config.example.json         # 服务端单端口 SIP022 + IPv4/IPv6 双栈配置示例
├── config.multiport.example.json # 服务端单进程多端口配置示例（servers[]）
├── config.client.example.json  # 客户端配置示例（含系统/Wi-Fi 代理选项）
├── deploy/
│   ├── ss-server.service       # Debian 13 Systemd 守护进程单元文件（含安全加固与多端口限额）
│   ├── install-debian13.sh     # Debian 13 (x86_64) 服务端一键安装脚本（支持单端口/多端口/自定义配置/卸载）
│   └── macos-tun-proxy.sh      # macOS 纯命令行 utun 全局透明代理一键启停脚本（支持 Gemini.app 等原生 App）
├── dist/
│   ├── ss-server-macos-arm64   # macOS (arm64) 服务端预编译二进制
│   ├── ss-server-linux-x86_64  # Debian 13 (Linux x86_64) 服务端预编译二进制
│   ├── ss-local-macos-arm64    # macOS (arm64) 命令行客户端预编译二进制
│   └── ss-local-linux-x86_64   # Debian 13 (Linux x86_64) 命令行客户端预编译二进制
├── src/
│   ├── main.c                  # 服务端入口、self-pipe 优雅信号处理与主循环
│   ├── config.h/.c             # 服务端 CLI 参数与多端口 JSON 配置解析
│   ├── local_main.c            # 客户端入口、信号优雅退出与系统/Wi-Fi 代理自动恢复
│   ├── client_config.h/.c      # 客户端 CLI 参数与 JSON 配置解析
│   ├── local_tcp.h/.c          # 本地非阻塞代理（单端口自动识别 SOCKS5 + HTTP/HTTPS CONNECT + /proxy.pac）
│   ├── local_udp.h/.c          # 本地 SOCKS5 UDP ASSOCIATE 双向加密中继
│   ├── sysproxy.h/.c           # macOS (Wi-Fi networksetup) & Debian 13 (GNOME/KDE/NetworkManager Wi-Fi) 代理控制
│   ├── log.h/.c                # 线程安全分级日志
│   ├── buffer.h/.c             # 溢出安全动态字节缓冲区（<stdckdint.h>）
│   ├── addr.h/.c               # SOCKS5 地址编解码（IPv4/Domain/IPv6）
│   ├── base64.h/.c             # 严格 RFC 4648 Base64 编解码
│   ├── blake3.h/.c             # 纯 C23 BLAKE3 实现
│   ├── xchacha20.h/.c          # HChaCha20 & XChaCha20-Poly1305 AEAD 实现
│   ├── replay.h/.c             # 双缓冲 Bloom Filter + 2048-bit UDP 滑动窗口
│   ├── crypto.h/.c             # 服务端 & 客户端 SIP022 / AEAD-2017 核心加解密实现
│   ├── evloop.h/.c             # 跨平台事件循环（kqueue / epoll / poll）
│   ├── dns.h/.c                # 异步 DNS 线程池（支持 ipv6_first）
│   ├── tcp_relay.h/.c          # 服务端非阻塞 TCP 中继状态机
│   └── udp_relay.h/.c          # 服务端非阻塞 UDP 中继与双栈会话管理
└── tests/
    ├── test_crypto.c           # 单元测试（官方 BLAKE3/HChaCha20/RFC5869 向量、SIP022、防重放等）
    └── test_e2e.c              # 双栈 IPv4+IPv6 端到端集成测试（v4<->v4、v6<->v6、v4<->v6、DNS、半关闭、重放）
```

## 编译与测试

需要支持 C23 的编译器（macOS Apple Clang / Debian 13 GCC 14+）及 OpenSSL 开发库（`libcrypto`）。

```bash
# 1. 本机编译（macOS 或 Debian 13 Linux）
make

# 2. 运行全部单元测试与 IPv4+IPv6 端到端集成测试
make test

# 3. 开启 AddressSanitizer + UndefinedBehaviorSanitizer 运行全套测试
make asan

# 4. 在 macOS 上通过 Docker 构建并测试 Debian 13 (Linux x86_64) 产物
make debian13-x86_64
```

## 运行方式

```bash
# 生成 32 字节 SIP022 PSK（2022-blake3-aes-256-gcm / 2022-blake3-chacha20-poly1305）
openssl rand -base64 32

# 生成 16 字节 SIP022 PSK（2022-blake3-aes-128-gcm）
openssl rand -base64 16

# 命令行启动（默认双栈监听 [::]:8388，开启 TCP + UDP）
./ss-server -m 2022-blake3-aes-256-gcm -k "<Base64密钥>" -u -v

# 仅 IPv4 监听
./ss-server -s 0.0.0.0 -p 8388 -m 2022-blake3-aes-256-gcm -k "<Base64密钥>" -u

# IPv6 优先 DNS 解析（适合纯 IPv6 服务器）
./ss-server -s "::" -p 8388 -m 2022-blake3-aes-256-gcm -k "<Base64密钥>" -u -6

# 使用 JSON 配置文件启动（单端口或多端口）
./ss-server -c config.example.json
./ss-server -c config.multiport.example.json
```

### 单进程多端口配置

支持两种多端口 JSON 写法（共享同一个 `epoll`/`kqueue` 事件循环、异步 DNS 线程池和 Salt 防重放过滤器）：

1. **`port_password` 简洁映射**（所有端口共享顶层 `method`、`server`、`mode`、`timeout`）：

```json
{
    "server": "::",
    "method": "2022-blake3-aes-256-gcm",
    "timeout": 300,
    "mode": "tcp_and_udp",
    "port_password": {
        "8388": "<32字节Base64-PSK-1>",
        "8389": "<32字节Base64-PSK-2>"
    }
}
```

2. **`servers` 数组**（每个端口可独立设置算法、模式、监听地址与超时，未指定字段继承顶层配置，见 [config.multiport.example.json](config.multiport.example.json)）。

### 参数说明

| 参数 | 说明 | 默认值 |
| --- | --- | --- |
| `-c <file>` | JSON 配置文件路径 | 无 |
| `-s <addr>` | 监听地址（支持 IPv4 / IPv6；`::` 为双栈） | `::` |
| `-p <port>` | 监听端口 | `8388` |
| `-k <password>` | Base64 PSK（SIP022）或密码（AEAD-2017） | 必填 |
| `-m <method>` | 加密算法（SIP022 或 AEAD-2017） | `2022-blake3-aes-256-gcm` |
| `-t <seconds>` | 空闲连接超时时间（秒） | `300` |
| `-u` | 同时启用 TCP 与 UDP 转发 | 关闭 |
| `-U` | 仅启用 UDP 转发 | 关闭 |
| `-6` | DNS 解析优先 IPv6（AAAA 记录） | 关闭 |
| `-v` | 启用 DEBUG 级别日志 | 关闭 |
| `-h` | 打印帮助信息 | — |

## Debian 13 (x86_64) Systemd 守护进程部署

### 1. 手动上传二进制和部署文件到 Debian 13 服务器

将以下文件上传到 Debian 13 服务器的同一目录（如 `~/ss-deploy/`，可通过 `scp`、SFTP 或面板上传）：

- `dist/ss-server-linux-x86_64`
- `deploy/ss-server.service`
- `deploy/install-debian13.sh`
- （可选）自定义多端口配置，如 `config.multiport.example.json`

`scp` 上传示例：

```bash
scp dist/ss-server-linux-x86_64 deploy/ss-server.service deploy/install-debian13.sh user@your-server:~/
```

### 2. 登录 Debian 13 服务器执行安装脚本

在文件所在目录运行 `install-debian13.sh`（自动识别同目录二进制与 unit 文件，自动校验 ELF `x86_64` 架构与 `libcrypto.so.3` 依赖）：

```bash
# 1. 单端口默认安装，或原地升级二进制与 systemd（保留服务器已有 /etc/shadowsocks/config.json）
sudo bash install-debian13.sh

# 2. 单进程多端口安装（自动为每个端口生成独立 SIP022 PSK，备份旧配置并自动放行 ufw）
sudo bash install-debian13.sh \
    --ports 8388,8389,8390 --method 2022-blake3-aes-256-gcm --force-config --open-firewall

# 3. 使用手动上传的自定义 JSON 配置（如 servers[] 混合算法多端口配置）
sudo bash install-debian13.sh --config ./config.multiport.example.json --open-firewall

# 4. 卸载服务与二进制（默认保留 /etc/shadowsocks 配置目录）
sudo bash install-debian13.sh --uninstall

# 5. 查看全部参数 
bash install-debian13.sh --help
```

常用运维命令（在 Debian 13 服务器上执行）：

```bash
sudo systemctl status ss-server        # 查看运行状态
sudo systemctl restart ss-server       # 修改 /etc/shadowsocks/config.json 后重启
sudo journalctl -u ss-server -f        # 实时查看日志
sudo ss -tulnp | grep ss-server        # 查看所有多端口 TCP/UDP 监听状态
```

## 命令行客户端（`ss-local`）与 Wi-Fi / 系统网络代理

`ss-local` 为纯命令行 C23 客户端（无 GUI），本地监听端口默认**同时自动识别 SOCKS5（含 `UDP ASSOCIATE`）、HTTP/HTTPS `CONNECT` 代理，并内置 `http://127.0.0.1:1080/proxy.pac`**，也支持通过 `--http-port` 指定独立 HTTP 端口。

### 启动客户端并自动开启 macOS / Debian 13 网络代理（Wi-Fi）

加上 `--sys-proxy`（或 `-P`）后，启动时会自动配置系统/Wi-Fi 网络代理；按 `Ctrl+C`（`SIGINT` / `SIGTERM` / `SIGHUP`）退出时**自动关闭并恢复系统代理**：

```bash
# macOS: 连接服务端并自动开启 Wi-Fi 网络代理（SOCKS5 + HTTP/HTTPS + 本地地址绕过）
./dist/ss-local-macos-arm64 \
    -s <服务器IP或域名> -p 8388 -m 2022-blake3-aes-256-gcm -k "<Base64-PSK>" \
    -b 127.0.0.1 -l 1080 -u --sys-proxy

# macOS: 显式指定网络服务名（默认自动识别 "Wi-Fi"）或仅启用 SOCKS5
./dist/ss-local-macos-arm64 -c config.client.example.json --sys-proxy --proxy-service "Wi-Fi"

# Debian 13 (x86_64): 自动适配 GNOME (gsettings) / KDE / NetworkManager Wi-Fi (nmcli + /proxy.pac) / 无桌面 env
./dist/ss-local-linux-x86_64 \
    -s <服务器IP或域名> -p 8388 -m 2022-blake3-aes-256-gcm -k "<Base64-PSK>" \
    -b 127.0.0.1 -l 1080 -u --sys-proxy

# Debian 13: 显式指定 NetworkManager Wi-Fi 连接名称
./dist/ss-local-linux-x86_64 -c config.client.example.json --sys-proxy --proxy-backend nm --proxy-service "<Wi-Fi名称>"
```

### 独立代理控制命令（无需连接服务端）

```bash
# 查看当前 macOS (Wi-Fi) / Debian 13 网络代理状态
./ss-local --sys-proxy-status

# 手动开启 / 关闭 macOS (Wi-Fi) 或 Debian 13 系统代理（若进程被 kill -9 可用此命令一键恢复）
./ss-local --sys-proxy-on -b 127.0.0.1 -l 1080
./ss-local --sys-proxy-off

# 在无桌面终端直接注入代理环境变量（curl / git / apt 等）
eval "$(./ss-local --print-env -b 127.0.0.1 -l 1080)"
```

### macOS `utun` 全局透明代理（适用于 Gemini.app 等不读系统代理的原生 App）

部分原生 macOS 客户端（例如官方 [Gemini.app](https://gemini.google.com/app/download)）会绕过 macOS Wi-Fi 系统代理设置。可使用 [macos-tun-proxy.sh](deploy/macos-tun-proxy.sh) 配合轻量命令行工具 `tun2proxy`（`brew install tun2proxy`）或 `tun2socks` 在内核 `utun` 层面接管全机流量到 `ss-local`：

```bash
# 0. 安装一次 tun2proxy（Homebrew 官方核心仓库，纯命令行无 GUI）
brew install tun2proxy

# 1. 检查本机依赖
./deploy/macos-tun-proxy.sh --check

# 2. 使用配置文件一键开启 macOS utun 全局透明代理（自动防回环、防 DNS 污染、防 IPv6 绕过，Ctrl+C 自动还原）
sudo ./deploy/macos-tun-proxy.sh -c config.client.example.json

# 3. 或直接传命令行参数启动
sudo ./deploy/macos-tun-proxy.sh \
    -s <你的Debian13服务器IP> -p 8388 -m 2022-blake3-aes-256-gcm -k "<Base64-PSK>"

# 4. 若终端被意外强杀（kill -9），一键还原全部 macOS 路由、DNS 与 IPv6 设置
sudo ./deploy/macos-tun-proxy.sh --restore
```

### 客户端参数说明

| 参数 | 说明 | 默认值 |
| --- | --- | --- |
| `-c <file>` | 客户端 JSON 配置文件（见 [config.client.example.json](config.client.example.json)） | 无 |
| `-s <host>` | 远端 `ss-server` 地址（支持 IPv4 / IPv6 / 域名） | 必填 |
| `-p <port>` | 远端 `ss-server` 端口 | `8388` |
| `-k <password>` | Base64 PSK（SIP022）或密码（AEAD-2017） | 必填 |
| `-m <method>` | 加密算法（SIP022 或 AEAD-2017） | `2022-blake3-aes-256-gcm` |
| `-b <addr>` | 本地监听地址（支持 `127.0.0.1`、`::1`、`::`） | `127.0.0.1` |
| `-l <port>` | 本地 SOCKS5 + HTTP/HTTPS 代理端口 | `1080` |
| `--http-port <port>` | 可选独立 HTTP/HTTPS 代理端口（`0` 表示复用 `-l`） | `0` |
| `-u` | 启用 SOCKS5 `UDP ASSOCIATE` 中继 | 关闭 |
| `-6` | 解析远端服务端域名时优先 IPv6（AAAA） | 关闭 |
| `-P` / `--sys-proxy` | 启动时自动开启 macOS (Wi-Fi) / Debian 13 系统代理，退出时自动关闭 | 关闭 |
| `--proxy-service <name>` | 指定 macOS 服务名（如 `"Wi-Fi"`）或 Debian 13 NM Wi-Fi 名称 | `auto` |
| `--proxy-socks-only` | 系统代理仅启用 SOCKS5（不设置 HTTP/HTTPS） | 关闭 |
| `--proxy-backend <name>` | 强制指定代理后端：`auto` / `macos` / `gnome` / `kde` / `nm` / `env` | `auto` |
| `--sys-proxy-on/off/status` | 独立开启 / 关闭 / 查看系统（Wi-Fi）代理状态 | — |
| `--print-env` | 输出终端 `export http_proxy/https_proxy/all_proxy` 语句 | — |
