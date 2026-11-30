# Daybreak Journal · AnyTLS 单端口部署

[anytls_wispbyte.py](./anytls_wispbyte.py) 是一个使用 Python 和带 AnyTLS 模块的 Caddy 的单文件启动脚本。网页、状态 API 和 AnyTLS 共用一个公网 TCP 端口。支持 Wispbyte 网页回源、VPS 直连、IP 节点和域名节点，启动后自动生成 Mihomo 配置。

首页是英文个人博客 **Daybreak Journal**，采用单页布局，页底提供两个 JSON API 直达链接。

## 1. 快速开始

1. 将 [anytls_wispbyte.py](./anytls_wispbyte.py) 上传到服务端，建议使用 Python 3.11 或更新版本。
2. 在平台面板设置环境变量。保留平台网页入口可使用下方的 Wispbyte 示例，VPS 直连可使用域名示例。
3. 启动脚本，确认控制台显示共享入口。将生成的 `anytls/mihomo.yaml` 导入支持 AnyTLS 的 Mihomo 客户端。

```bash
python3 anytls_wispbyte.py
```

如果平台入口固定为 `main.py`，可将脚本改名后运行 `python3 main.py`。下面的配置块是环境变量示例，在托管面板中逐项填写即可。请把示例 IP、域名、端口和密码换成自己的值。环境变量优先于脚本中的默认值。

Linux `amd64` 和 `arm64` 可以自动从 GHCR 获取预编译 Caddy。也可以用 `CADDY_BIN` 指向已有的可执行文件，前提是它包含 `caddy.listeners.anytls` 模块。Python 部分只使用标准库。

## 2. 运行方式

| 部署模式 | 公网入口 | 网页访问 |
| --- | --- | --- |
| `DEPLOYMENT=wispbyte` | 同一 TCP 端口接收 HTTP、HTTPS 和 AnyTLS | 可以保留平台分配的网页域名，也可以直接访问公开的 HTTP 端口 |
| `DEPLOYMENT=direct` | Caddy 在同一 TCP 端口处理 HTTPS 和 AnyTLS | 通过直连域名或 IP 访问 HTTPS |

```text
Wispbyte 共享入口
平台网页回源 ── HTTP ──┐
公网直连 ── HTTPS/AnyTLS ─┴─ PORT
                           ├─ HTTP → Python 首页和 API
                           └─ TLS  → Caddy → HTTPS 首页和 API，或 AnyTLS

直连共享入口
公网直连 ── HTTPS/AnyTLS ── PORT（Caddy）
                           ├─ HTTPS → Python 首页和 API
                           └─ AnyTLS → 代理转发
```

平台的普通 HTTP/HTTPS 反向代理用于网页。AnyTLS 需要公网可达的原始 TCP 入口。两者可以到达服务器的同一个监听端口，但平台对外的网页端口和节点拨号端口可能不同。[Cloudflare 代理端口说明](https://developers.cloudflare.com/fundamentals/reference/network-ports/)

## 3. IP 和域名怎么选

### Wispbyte 网页域名 + AnyTLS 直连 IP

适合平台分配了网页子域名，同时面板提供公网 IP 和 TCP 映射的情况。将 `PORT` 设为容器主监听端口。

```dotenv
DEPLOYMENT=wispbyte
ANYTLS_MODE=ip
DOMAIN=site.example.com
PUBLIC_SERVER_HOST=203.0.113.10
SNI=site.example.com
PORT=12180
WEB_ORIGIN_SCHEME=http
ANYTLS_PASSWORD=replace-with-a-long-random-password
```

访客打开平台的网页域名，Mihomo 连接公网 IP 的 TCP 端口。示例假定公网端口也为 `12180`。如果公网映射端口不同，另设 `PUBLIC_SERVER_PORT` 为客户端实际连接的端口。

### 只有公网 IP

```dotenv
DEPLOYMENT=wispbyte
ANYTLS_MODE=ip
DOMAIN=
PUBLIC_SERVER_HOST=203.0.113.10
SNI=anytls.local
PORT=12180
WEB_ORIGIN_SCHEME=http
ANYTLS_PASSWORD=replace-with-a-long-random-password
```

在面板里明确留空 `DOMAIN`。如果面板不能保存空值，就在脚本配置区将 `DOMAIN` 改为 `""`。`anytls.local` 是 TLS 握手使用的名称，无需添加 DNS 记录。Mihomo 拨公网 IP。网页可访问 `http://203.0.113.10:12180/`，也可使用 HTTPS 并在客户端信任 Caddy 的本地 CA。

### 用直连域名作为 AnyTLS 节点地址

将自有域名的 `A` 记录指向服务器公网 IPv4。使用 Cloudflare 管理 DNS 时，选择 **仅 DNS**，让客户端直达原始 TCP 端口。

```dotenv
DEPLOYMENT=direct
ANYTLS_MODE=domain
DOMAIN=node.example.com
SNI=node.example.com
PORT=443
TLS_MODE=auto
MIHOMO_SKIP_CERT_VERIFY=false
ANYTLS_PASSWORD=replace-with-a-long-random-password
```

清空旧的 `PUBLIC_SERVER_HOST` 和 `SERVER_HOST`，让 Mihomo 使用 `DOMAIN` 拨号。上述示例以 VPS 直连为例，Caddy 会为满足验证条件的域名管理 HTTPS 证书。若托管平台需要保留 HTTP 网页回源，可以使用 `DEPLOYMENT=wispbyte` 和平台主端口。Wispbyte 模式默认使用 Caddy 本地 CA，客户端要正常校验证书，需要信任该 CA 或配置受信证书。[Caddy 自动 HTTPS 文档](https://caddyserver.com/docs/automatic-https)

## 4. 常用环境变量

| 变量 | 用途 |
| --- | --- |
| `DEPLOYMENT` | 默认 `wispbyte`，也可选 `direct` |
| `ANYTLS_MODE` | 默认 `ip`。用直连域名拨号时设为 `domain` |
| `DOMAIN` | 域名模式的目标名称，也可作为 Wispbyte 网页域名。纯 IP 部署可明确留空 |
| `PUBLIC_SERVER_HOST` | 覆盖 Mihomo 的拨号地址，优先于 `SERVER_HOST`。IP 模式建议填面板分配的公网 IP |
| `SNI` / `ANYTLS_SNI` | TLS 握手名称，优先读取 `SNI`。必须是具体 DNS 名称。IP 模式可用 `anytls.local` |
| `PORT` | 共享监听端口。优先级为 `PORT` → `ANYTLS_PORT` → `SERVER_PORT` → 自动选择本地空闲端口 |
| `PUBLIC_SERVER_PORT` | Mihomo 实际连接的公网端口。省略时与监听端口相同 |
| `ANYTLS_PASSWORD` | 至少 8 个字符。留空时，每次运行会生成新的随机密码 |
| `TLS_MODE` | 默认 `auto`。设为 `internal` 使用 Caddy 本地 CA。IP 和 Wispbyte 模式默认采用本地 CA |
| `WEB_ORIGIN_SCHEME` | 默认 `http`。平台需要 HTTPS 回源时设为 `https`，并配置平台信任的源站证书 |
| `WEB_ORIGIN_CERT` / `WEB_ORIGIN_KEY` | 成对填写 PEM 证书链和私钥的文件路径，用于对应的 TLS 站点 |
| `MIHOMO_SKIP_CERT_VERIFY` | 默认 `true`，生成的 Mihomo 配置会跳过证书身份校验。使用受信证书或在客户端信任本地 CA 后可设为 `false` |
| `PRINT_MIHOMO_CONFIG` | 默认 `true`，完整 YAML 会打印到控制台。设为 `false` 仅生成文件 |

托管平台建议显式设置 `PORT`。脚本自动分配的是本地监听端口，公网映射仍由平台决定。默认控制台输出、`mihomo.yaml`、`config.json` 和生成的 `Caddyfile` 都可能包含节点密码，发布仓库或分享日志前请删去敏感值。

## 5. 页面、接口和运行文件

| 路径 | 响应 |
| --- | --- |
| `/` | Daybreak Journal 英文博客首页 |
| `/api/status` | JSON 服务状态 |
| `/api/routes` | JSON 路由列表 |
| `/py`、`/py/` | 跳转至首页 |

默认生成文件与运行目录：

```text
anytls/
├── Caddyfile       # Caddy 和 AnyTLS 配置
├── config.json     # 服务连接信息
├── mihomo.yaml     # Mihomo 客户端配置
├── app.log         # 脚本日志
├── .local/bin/     # 默认下载的 Caddy 二进制文件
└── caddy/          # Caddy 证书和运行数据
```

## 6. 常见问题

| 现象 | 检查方法 |
| --- | --- |
| 网页正常，Mihomo 握手超时 | 检查节点是否拨到了平台的网页代理域名。改用面板的公网 IP 和实际 TCP 映射端口，或使用仅 DNS 的直连域名 |
| `sni is required` | 检查启动的是带 SNI 兼容修复的当前脚本。给 `SNI` 填具体 DNS 名称后重启，例如纯 IP 模式填 `anytls.local` |
| IP 网页的 HTTPS 显示证书警告 | Caddy 为 IP 默认使用本地 CA。按需信任这套 CA，或使用受信证书。Wispbyte 的普通 HTTP 回源可以继续使用平台提供的网页 HTTPS |
| 重启后旧节点认证失败 | 如果之前留空了 `ANYTLS_PASSWORD`，随机密码会随进程重启而变化。固定新密码并重新导入生成的 YAML |
| 平台分配的端口与 Mihomo 显示的端口不同 | `PORT` 填服务器监听端口，`PUBLIC_SERVER_PORT` 填平台公布的 TCP 映射端口 |

文档结构参考 [free-py README](https://github.com/albertniu-art/free-py/blob/main/README.md)。配置字段和路径以本目录的 [anytls_wispbyte.py](./anytls_wispbyte.py) 为准。
