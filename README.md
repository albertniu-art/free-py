# AnyTLS + Website 单端口多协议管理器

一个基于 Python + Caddy 的轻量级服务管理程序，将 HTTPS 网站和 AnyTLS 代理整合到同一个 TCP 监听端口，实现单端口、多协议共存。

支持 IP 和域名两种连接模式，自动检测公网 IPv4 / IPv6 地址，自动生成 Mihomo 客户端配置，并提供 Web 状态接口。

## 1. 项目功能

- **单端口复用**：Caddy 统一监听 TCP 端口，同时处理 HTTPS 网站和 AnyTLS 连接。
- **HTTPS 网站**：访问 `/` 显示服务运行状态。
- **Python 接口**：访问 `/py` 或 `/py/` 返回 Python 服务信息。
- **状态接口**：访问 `/api/status` 获取 JSON 状态信息。
- **双连接模式**：支持 IP 直连模式和域名连接模式。
- **TLS SNI**：支持独立配置 SNI，IP 连接模式也需要提供证书对应的域名。
- **证书管理**：通过 Base64 环境变量注入 TLS 证书和私钥。
- **自动检测公网 IP**：尝试获取公网 IPv4 和 IPv6 地址。
- **公网地址覆盖**：支持配置平台分配的公网代理域名和端口。
- **自动生成密码**：未设置 AnyTLS 密码时自动生成随机密码。
- **自动生成客户端配置**：生成 Mihomo YAML 配置文件。
- **进程监控**：Caddy 意外退出时自动重启，并采用递增重启间隔。
- **轻量化运行**：不依赖 Python 第三方 pip 包，不需要 systemd 或 apt。

## 2. 项目运行架构

```text
                  客户端
                     |
                     | TCP / TLS
                     |
               Caddy 统一入口
                     |
               同一个监听端口
                     |
             TLS / 协议识别与分流
                /          \
               /            \
          HTTPS 网站         AnyTLS
              |                |
         Python Web服务     AnyTLS服务
              |
       -----------------
       |       |       |
       /      /py   /api/status
       |       |       |
       首页   Python   状态接口
```

说明：

- Caddy 负责统一入口和协议分流。
- Python Web 服务仅监听本机 `127.0.0.1:8080`。
- AnyTLS 和 HTTPS 共用外部 TCP 监听端口。
- 实际协议识别、TLS 终止和连接转发依赖对应的 Caddy AnyTLS 插件及 Caddyfile 配置。

## 3. 项目文件结构

```text
project/
├── main.py                 # Python 主程序
├── Caddyfile               # Caddy 与 AnyTLS 分流配置
├── certs/
│   ├── fullchain.pem       # TLS 完整证书链
│   └── privkey.pem         # TLS 私钥
└── anytls/
    ├── config.json         # 服务端连接信息
    ├── mihomo.yaml         # Mihomo 客户端配置
    └── manager.log         # 运行日志
```

说明：

- `main.py` 负责环境变量读取、证书写入、网站服务、配置生成和进程管理。
- `Caddyfile` 负责 Caddy 入口及协议分流。
- `certs/` 存放运行时生成的 TLS 证书文件。
- `anytls/` 存放自动生成的配置文件和日志。

注意：程序不会自动下载 Caddy，也不会自动安装 AnyTLS 插件。部署环境必须预先提供 `/usr/bin/caddy` 和正确的 Caddyfile。

## 4. 连接模式

### 4.1 IP 连接模式

默认配置：

```python
ANYTLS_MODE = "ip"
DOMAIN = ""
SNI = "docs.microsoft.com"
```

特点：

- 客户端连接地址使用公网 IP。
- 不要求配置自己的连接域名。
- TLS SNI 使用独立配置的域名。
- TLS 证书必须覆盖所配置的 SNI 域名。

示例：

```text
服务器地址：1.2.3.4
服务器端口：443
SNI：example.com
证书域名：example.com
```

注意：这里的 IP 和域名仅为示例。不能随意使用其他网站的域名作为 SNI，必须使用自己控制且与服务器证书匹配的域名。

### 4.2 域名连接模式

配置：

```python
ANYTLS_MODE = "domain"
DOMAIN = "example.com"
SNI = "example.com"
```

特点：

- 客户端连接地址使用指定域名。
- `DOMAIN` 为连接地址。
- `SNI` 为 TLS 握手使用的服务器名称。
- 默认情况下 SNI 可以通过 `DOMAIN` 自动补充。

也可以单独配置：

```bash
ANYTLS_MODE=domain
DOMAIN=example.com
ANYTLS_SNI=example.com
```

## 5. 环境变量配置

### 5.1 必需环境变量

| 环境变量 | 说明 |
|---|---|
| `TLS_CERT_B64` | Base64 编码的完整 TLS 证书链 |
| `TLS_KEY_B64` | Base64 编码的 TLS 私钥 |
| `ANYTLS_SNI` | TLS 证书对应的域名 |

IP 模式和域名模式都必须提供 TLS 证书及私钥。

### 5.2 连接模式配置

| 环境变量 | 默认值 | 说明 |
|---|---|---|
| `ANYTLS_MODE` | `ip` | 连接模式：ip 或 domain |
| `DOMAIN` | 空 | 域名模式下的连接域名 |
| `ANYTLS_SERVER` | 自动检测 | 手动指定服务端连接地址 |
| `ANYTLS_SNI` | 代码默认值或 DOMAIN | TLS 握手 SNI |

### 5.3 端口配置

端口读取优先级：

```text
ANYTLS_PORT
     ↓
SERVER_PORT
     ↓
PORT
     ↓
自动分配
```

| 环境变量 | 说明 |
|---|---|
| `ANYTLS_PORT` | AnyTLS 监听端口 |
| `SERVER_PORT` | 平台分配的服务端口 |
| `PORT` | 平台默认端口 |

如果平台提供固定端口，建议优先使用平台指定的端口。

### 5.4 公网代理配置

| 环境变量 | 说明 |
|---|---|
| `ANYTLS_PUBLIC_SERVER` | 平台分配的公网代理域名或 IP |
| `ANYTLS_PUBLIC_PORT` | 平台分配的公网代理端口 |

适用于 Koyeb 等通过 TCP Proxy 提供公网访问入口的平台
