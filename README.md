# 朝汐 · Daybreak Journal ｜ AnyTLS 单端口部署

用一个 Python 脚本启动博客、管理页面和 AnyTLS 服务。浏览器打开 **Daybreak Journal**，Mihomo 客户端连接同一个公网 TCP 端口。Python 负责网页、配置生成和进程管理，带 AnyTLS 模块的 Caddy 负责 TLS 和节点连接。

首页公开访问。点击页脚右下角的 **`···`**，使用 `admin` 和节点密码登录，即可查看运行状态、复制接口链接、获取节点 JSON 或下载完整的 Mihomo YAML。

> **先选启动方式。** 有一个可用的公网 TCP 端口时，直接运行 `python3 app.py` 或 `python3 main.py`。如果平台固定用 Uvicorn 接收网页请求，指定 `main:app`，并为节点另外提供原始 TCP 映射。只开放 HTTP 的平台无法接收公网 AnyTLS 连接。

[快速开始](#quickstart) · [选择入口](#entry) · [部署示例](#examples) · [环境变量](#settings) · [管理和接口](#api) · [排查问题](#faq)

<a id="quickstart"></a>
## 1. 快速开始

### FastAPI 异步启动

使用 `python3 main.py` 或 `uvicorn main:app --workers 1 --lifespan on`。Docker 需设置 `START_FILE=main.py`。优先由 FastAPI 生命周期启动。平台跳过生命周期时，首次 GET 或 HEAD 请求会立即创建后台线程，网页无需等待 Caddy 下载完成。进程内锁防止并发请求重复启动，文件锁防止多个进程同时操作同一运行目录。后台负责地址探测、Caddy 检查和下载、配置验证、启动与重试。默认共享模式下 HTTP 可先响应，直连 HTTPS 和 AnyTLS 仍需等 Caddy 就绪。

登录后打开 `/api/status`。`starting` 表示正在初始化，`retrying` 表示失败后正在等待重试，`running` 表示进程已通过本地 TCP 监听检查。查看 startup_trigger 确认触发来源，lifespan 表示正常启动，first_request 表示首次请求兜底。failed/thread 表示线程创建失败。`stage` 标识当前步骤，`detail` 提供提示。重试间隔从 3 秒逐步增加至 60 秒。Mihomo 接口在本地监听就绪前返回 HTTP 503，避免误发尚不可用的配置。公网连通性需另行测试。

首次请求启动仍需要允许长期后台进程、可写目录和公网 TCP 映射。平台冻结进程或强制终止容器时，后台线程也会停止。

本次异步调整仅适用于 main.py。原生 app.py 保持原启动顺序。

### 先选一种启动方式

| 目标 | 启动命令 | 能用的功能 |
| --- | --- | --- |
| Linux 服务器或允许自定义启动命令的平台 | `python3 app.py` | 首页、管理页面、AnyTLS、JSON、YAML |
| FastAPI 管理完整服务 | `python3 main.py` | 同端口分流，Uvicorn 自动使用内部端口 |
| Docker 部署 | 使用仓库的 `Dockerfile` | 容器启动完整服务，需映射 TCP 端口 |
| 平台接管 Uvicorn | `uvicorn main:app --workers 1` | 网页用 Uvicorn 端口，节点用独立 TCP 端口 |

### 在 Linux 上启动完整服务

1. 下载仓库 ZIP 并解压，进入能看到 `app.py` 的目录。也可以只上传 `app.py`。建议使用 Python 3.11 或更新版本。
2. 确认服务器的公网 IP、内部监听端口和外部 TCP 映射端口。下例假设内外端口均为 `12180`。请将文档示例 IP 换成实际公网 IP。
3. 在 Bash 中运行以下命令。密码通过交互输入，至少 8 个字符。使用托管面板时，请将这些变量逐项填入平台的环境变量或密钥设置。

```bash
export DEPLOYMENT=wispbyte
export ANYTLS_MODE=ip
export PUBLIC_SERVER_HOST=203.0.113.10
export SNI=anytls.local
export PORT=12180
read -rs -p '输入节点和管理页面共用的密码: ' PW
echo
export PW
python3 app.py
```

首次启动时，脚本检查 Caddy 模块，按需从 GHCR 下载并校验镜像层，生成配置并启动 Caddy。自动下载支持 Linux amd64 和 arm64。已有可执行文件时，可用 `CADDY_BIN` 指向包含 AnyTLS 模块的 Caddy。

### 如何确认部署成功

- **网页**　访问首页，确认出现 Daybreak Journal。纯 IP 示例可用 `http://203.0.113.10:12180/` 测试公开首页。请通过可信 HTTPS 登录。
- **进程**　打开 `/api/status`，确认 `status` 为 `running` 且有 `caddy_pid`。这说明本地 Caddy 进程仍在运行。
- **配置**　检查 `/api/mihomo.json` 中的 `server` 和 `port` 是否与平台公布的公网 TCP 地址一致。
- **连接**　将 `/mihomo.yaml` 导入支持 AnyTLS 的 Mihomo 客户端，从外部网络测试连接。此步骤能验证公网映射和节点认证。

<a id="entry"></a>
## 2. 文件、启动入口和流量分流

### 仓库中每个文件的作用

| 文件 | 用途 |
| --- | --- |
| `app.py` | 默认完整脚本，可以独立运行 |
| `main.py` | 独立 FastAPI 版本，由 lifespan 或首次请求触发生成配置、管理 Caddy 及异常重启 |
| `requirements.txt` | 声明 FastAPI 和 Uvicorn 的版本，供构建或 ASGI 模式使用 |
| `Dockerfile` | 从镜像复制 Caddy，安装 Python 依赖，选择启动脚本 |
| `README.md` | 本文档 |

两个入口可以分别单独部署，互不导入。请只启动一个实例。首页为内嵌的红金海岸日出插画，包含三篇可展开的手记，无需额外静态文件。

**Docker 选择入口**　默认优先选择 `app.py`，文件不存在时选择 `main.py`。设置 `START_FILE=main.py` 可明确使用 FastAPI 模式。脚本启动失败不会改跑另一个文件。

### 两种完整部署模式

```text
wispbyte（默认）
公网 TCP → Python 共享端口 PORT
           ├─ HTTP → 首页和 API
           └─ TLS  → 本地 Caddy
                     ├─ HTTPS  → Python 首页和 API
                     └─ AnyTLS → 节点连接

direct
公网 TCP → Caddy 监听 PORT
           ├─ HTTPS  → Python 内部端口 WEB_PORT
           └─ AnyTLS → 节点连接
```

`wispbyte` 适合平台通过 HTTP 回源、客户端通过原始 TCP 直连的场景。`direct` 适合由 Caddy 直接接收公网 TLS 的服务器。两种模式都可以让客户端和网站共用服务器上的一个 TCP 入口。

### Enzica 和其他 Python 托管平台

平台允许自定义命令时，优先用 `python3 main.py` 启动 FastAPI。程序将 Uvicorn 绑定在本机动态端口，外层分流器接收公网连接。两个直接执行的入口都按 `PORT → ANYTLS_PORT → SERVER_PORT → 自动选空闲端口` 的顺序选端口。未配置时可从启动日志和 `/api/status` 查看结果。自动选取的端口仍需平台对外映射。

平台强制加载 ASGI 时，应用对象填 **`main:app`**，使用单个 worker，建议开启 lifespan，平台不支持时自动使用首次请求兜底。以网页端口 8000、节点 TCP 端口 12180 为例，先设置 `PW` 和 `PUBLIC_SERVER_HOST`，再执行以下命令。

```bash
export PORT=8000 ANYTLS_PORT=12180
python3 -m pip install -r requirements.txt
python3 -m uvicorn main:app --host 0.0.0.0 --port "$PORT" --workers 1 --lifespan on
```

- 外部 Uvicorn 模式下，网页回源端口按 `ASGI_PORT → PORT → UVICORN_PORT → 8000` 读取，须与实际 Uvicorn 端口一致。节点另按 `ANYTLS_PORT → SERVER_PORT → 自动选空闲端口` 读取，两者不可相同。
- `app.py` 使用标准库提供网页，没有 ASGI 对象。`main.py` 使用 FastAPI 和 Uvicorn，缺少依赖时会尝试通过 pip 补装。使用外部 Uvicorn 命令时，需要预先安装 Uvicorn。
- `requirements.txt` 指定 `fastapi==0.168.3` 和 `uvicorn>=0.30,<1`。建议在构建阶段安装，避免启动时依赖网络。设置 `AUTO_INSTALL=0` 可关闭依赖自动安装。

<a id="examples"></a>
## 3. 部署示例

以下配置均需另外设置 **`PW`**。示例域名和 IP 为占位值。面板中每行对应一个环境变量。脚本不会自动加载项目里的 `.env` 文件。

### A. 平台网页域名 + 公网 IP 节点

假设访客打开 `https://site.example.com`，平台将网页请求转发到容器的 `12180`，同时把公网 TCP 端口 `32180` 映射到同一个容器端口。

```dotenv
DEPLOYMENT=wispbyte
ANYTLS_MODE=ip
DOMAIN=site.example.com
PUBLIC_SERVER_HOST=203.0.113.10
SNI=site.example.com
PORT=12180
PUBLIC_SERVER_PORT=32180
WEB_ORIGIN_SCHEME=http
```

此时 Mihomo 应连接 **`203.0.113.10:32180`**。网页域名能正常打开，并不能证明公网 TCP 映射已经生效。若平台自动注入 `PORT`，沿用平台分配的值。

### B. 只有公网 IP

```dotenv
DEPLOYMENT=wispbyte
ANYTLS_MODE=ip
PUBLIC_SERVER_HOST=203.0.113.10
SNI=anytls.local
PORT=12180
```

清除旧的 `DOMAIN`。客户端直接连接公网 IP，`anytls.local` 仅用作 TLS 握手名称。此模式默认使用 Caddy 本地 CA。登录前请先建立可信的 HTTPS 访问方式，或使用受信任的管理通道。

### C. VPS + 直连域名

```dotenv
DEPLOYMENT=direct
ANYTLS_MODE=domain
DOMAIN=node.example.com
SNI=node.example.com
PORT=443
WEB_PORT=8080
TLS_MODE=auto
MIHOMO_SKIP_CERT_VERIFY=false
```

将域名解析到服务器公网 IP，确保原始 TCP 流量能直达服务器，并满足证书签发条件。清除旧的 `PUBLIC_SERVER_HOST` 和 `SERVER_HOST`，让客户端使用 `DOMAIN`。显式设置 `SNI` 与证书名称一致。内部 `WEB_PORT` 必须与 `PORT` 不同。

### D. Docker 构建和运行

保留 Dockerfile、requirements.txt 和至少一个 Python 入口。以下命令在仓库根目录执行，沿用示例 A 的端口映射。先在当前终端设置并导出 `PW`。

```bash
docker build -t daybreak-anytls .
docker run -d --name daybreak \
  -p 32180:12180/tcp \
  -e PW -e PORT=12180 -e PUBLIC_SERVER_PORT=32180 \
  -e PUBLIC_SERVER_HOST=203.0.113.10 -e SNI=site.example.com \
  -e DOMAIN=site.example.com -e DEPLOYMENT=wispbyte \
  -e DATA_DIR=/data -v daybreak-data:/data \
  daybreak-anytls
docker logs --tail 50 daybreak
```

`-p` 左侧是宿主机端口，右侧是容器端口。命名卷用于保存配置和证书。使用平台域名时，还要在平台设置网页回源地址。Dockerfile 构建时从 `ghcr.io/evaneonf/caddy-anytls:latest` 复制 Caddy 到 `/usr/local/bin/caddy`。

<a id="settings"></a>
## 4. 环境变量和密码

### 一个密码用于三处

节点连接、浏览器登录和 API 调用共用同一个密码。程序按以下顺序选择第一个非空值，忽略首尾空白。

```text
PW → ANYTLS_PASSWORD → PASSWORD（环境变量）→ 脚本中的 PASSWORD
```

例如，面板已设置 `PW` 时，只修改 `PASSWORD` 不会改变登录密码。建议只保留一个变量，使用平台密钥管理功能设置足够长的随机值。当前版本不读取 `API_TOKEN`。

- **完整模式**要求至少 8 个字符。全部留空时，每次启动都会生成新的随机密码。默认不在控制台打印密码，首次部署建议主动设置 `PW`。
- 两个入口都使用同一密码规则。节点配置中包含真实密码，请勿提交到仓库。
- **更换密码**后重启服务，重新登录并更新客户端配置。浏览器若缓存旧凭据，可用隐私窗口重新验证。

### 地址和端口

| 变量 | 默认值或选择规则 | 说明 |
| --- | --- | --- |
| `DEPLOYMENT` | `wispbyte` | 可选 `direct`，控制谁接收公网连接 |
| `ANYTLS_MODE` | `ip` | 可选 `domain`，控制客户端使用的节点地址 |
| `DOMAIN` | 空 | 域名模式必填。只填主机名，不带协议、端口或路径 |
| `PUBLIC_SERVER_HOST` | 优先于 `SERVER_HOST` | IP 模式建议明确填写真实入口 IP。自动探测到的出口 IP 可能与入口不同 |
| `SNI` | 依次读取 `SNI`、`ANYTLS_SNI`、`docs.microsoft.com` | 建议显式填自己的握手域名，与服务端证书匹配 |
| `PORT` | `PORT` → `ANYTLS_PORT` → `SERVER_PORT` | 都未设置时自动选本地空闲端口，平台未必会对外映射 |
| `PUBLIC_SERVER_PORT` | 与监听端口相同 | 写入 JSON 和 YAML 的公网 TCP 端口 |
| `LISTEN_HOST` | `0.0.0.0` | 共享入口绑定地址 |
| `WEB_HOST` / `WEB_PORT` | `127.0.0.1` / `8080` | 用于 app.py 的 direct 模式。直接运行 main.py 时内部网页端口自动分配 |

### 证书、依赖和日志

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `TLS_MODE` | `auto` | 可设 `internal`。IP 或 wispbyte 模式未指定证书时使用本地 CA |
| `WEB_ORIGIN_SCHEME` | `http` | 平台使用 HTTPS 回源时设为 `https`，并核对域名和证书 |
| `WEB_ORIGIN_CERT` / `WEB_ORIGIN_KEY` | 空 | 须成对填写证书链与私钥文件路径 |
| `MIHOMO_SKIP_CERT_VERIFY` | `true` | 默认跳过服务器身份校验。配置受信任证书或信任本地 CA 后建议设为 `false` |
| `PRINT_MIHOMO_CONFIG` | `false` | 开启后会把包含密码的完整 YAML 打到日志 |
| `CADDY_BIN` | `APP_PATH/.local/bin/caddy` | 可指定已有的 Caddy 可执行文件，Docker 镜像已设置此项 |
| `CADDY_IMAGE` / `CADDY_IMAGE_TAG` | `ghcr.io/evaneonf/caddy-anytls` / `latest` | 脚本下载预编译文件时使用。Docker 构建使用 Dockerfile 中的镜像地址 |
| `CADDY_LOG_LEVEL` / `LOG_LEVEL` | `ERROR` / `INFO` | 分别控制 Caddy 和 Python 日志 |
| `APP_PATH` / `DATA_DIR` | 设置 APP_PATH 即可直接使用该目录 | 建议需要持久化时显式指定独立的 `DATA_DIR` |

<a id="api"></a>
## 5. 页面、API 和运行文件

### 浏览器登录

打开首页，滑到最下方，点击右侧 **`···`**。通过可信 HTTPS 打开轻量登录页，直接输入节点密码。登录 Cookie 仅通过安全连接发送，30 分钟后或程序重启后失效。API 仍支持 Basic（用户名 admin）和 Bearer。登录后点击「复制链接」只会复制 URL，其他设备打开时仍需验证。

> **请通过可信 HTTPS 访问管理页面和接口。** 入口位置不提供访问保护。JSON 和 YAML 包含可直接使用的节点密码，请勿把返回内容贴入公开仓库、截图或工单。

| GET 路径 | 需要登录 | 返回内容 |
| --- | :---: | --- |
| `/`、`/py`、`/py/` | 否 | Daybreak Journal 首页 |
| `/links`、`/docs` | 是 | 管理页面、链接和接口说明 |
| `/api/status` | 是 | 运行状态、部署模式、监听端口、Caddy PID 和时间戳 |
| `/api/routes` | 是 | 路由名称、路径和响应类型 |
| `/api/mihomo` | 是 | 配置是否就绪、下载路径、JSON 路径和服务端文件路径 |
| `/api/mihomo.json` | 是 | 当前进程内的单个 Mihomo 节点对象 |
| `/mihomo.yaml` | 是 | 可导入客户端的完整 YAML，包含节点、策略组和规则 |

### 命令行调用

将 `BASE_URL` 改成可通过可信 HTTPS 访问的网站地址。使用 `--user admin` 时，curl 会提示输入密码，无需把密码写进命令。

```bash
BASE_URL=https://site.example.com
curl -fsS --user admin "$BASE_URL/api/status"
curl -fsS --user admin "$BASE_URL/api/mihomo.json"

# 限制新下载文件的读取权限
umask 077
curl -fsS --user admin "$BASE_URL/mihomo.yaml" -o mihomo.yaml
```

自动化调用也支持 Bearer 验证。以下示例假设调用端已将实际生效的密码存入 `PW`。如果服务端使用 `PASSWORD`，传入同一个密码值即可。

```bash
curl -fsS -H "Authorization: Bearer ${PW}" "$BASE_URL/api/mihomo.json"
```

### JSON 示例

按示例 A 配置后，节点接口返回以下结构。示例密码已隐藏，实际接口返回完整密码。

```json
{
  "name": "AnyTLS-Server",
  "type": "anytls",
  "server": "203.0.113.10",
  "port": 32180,
  "password": "<已隐藏>",
  "sni": "site.example.com",
  "skip-cert-verify": true
}
```

**动态读取的范围**　每次请求 JSON 时，程序用当前 Python 进程中的地址、端口、密码和 SNI 组装对象。YAML 下载使用启动时生成的内存副本。两者都不依赖请求时读取磁盘文件，也不会实时查询 Caddy 的连接数、流量或外部修改。修改面板变量后需要重启进程。

### 运行文件

两个入口都建议只设置一个运行根目录，例如：

```dotenv
APP_PATH=/data/daybreak
```

- `APP_PATH` 就是实际运行根目录。设为 `/data/daybreak` 时，默认配置为 `/data/daybreak/config.json` 和 `/data/daybreak/mihomo.yaml`，不会再增加用户编号子目录。
- 单项变量优先，绝对路径原样使用，相对路径从 `APP_PATH` 起算。单项变量未设置、为空或只有空格时，使用根目录内的默认位置。
- 根目录别名依次为 `APP_PATH → APP-PATH → app-path → BASE_PATH → BASEPATH → BASE_DIR`。仅设置旧变量 `DATA_DIR` 时，它也可作为根目录。若两者都设置，`DATA_DIR` 只控制子进程工作目录和 FastAPI 服务锁，未指定的文件仍跟随 `APP_PATH`。
- 运行时临时目录和缓存默认是 `APP_PATH/tmp` 和 `APP_PATH/cache`，也能用 `TEMP_DIR` 和 `CACHE_DIR` 单独指定。
- 可分别覆盖 `CERT_DIR`、`CADDYFILE`、`CONFIG_FILE`、`MIHOMO_FILE`、`LOG_FILE`、`CADDY_BIN`、`CADDY_DATA_DIR`、`CADDY_CONFIG_DIR`。外部证书和密钥路径仍可通过 `WEB_ORIGIN_CERT` 和 `WEB_ORIGIN_KEY` 成对指定。
- `CADDY_BIN` 指向现有文件时优先使用并检查模块。文件不存在时，脚本在指定位置创建父目录并下载。Docker 默认提供 `/usr/local/bin/caddy`，若要使用运行目录内的自动下载版本，将 `CADDY_BIN` 设为空。平台构建命令、系统 Python 环境及源码位置不受此设置控制。

例如仅将日志和节点配置文件放到其他位置，其余沿用默认目录：

```dotenv
APP_PATH=/data/daybreak
LOG_FILE=/var/log/daybreak/app.log
MIHOMO_FILE=exports/mihomo.yaml
```

上例中日志写入 `/var/log/daybreak/app.log`，YAML 写入 `/data/daybreak/exports/mihomo.yaml`。请确保运行用户能写入指定目录，并妥善保护含节点密码的文件。

- 登录 `/api/status` 查看 `base_dir`、`data_dir` 和 `caddy_path`。更换根目录不会自动迁移原配置、证书或缓存。

完全未设置根目录和 DATA_DIR 时，保留原有私有目录，通常是 Linux 下的 `/tmp/anytls-<UID>/`。例如进程 UID 为 1000 时，默认目录是 `/tmp/anytls-1000/`。

```text
APP_PATH/
├── tmp/               下载镜像层、pip 临时目录
├── cache/             pip 缓存和 main.py 自动安装的依赖
├── service.lock       main.py 后台进程锁
├── Caddyfile          Caddy 监听、证书和节点配置
├── config.json        服务地址、密码、端口和文件路径
├── mihomo.yaml        启动时生成的客户端配置
├── app.log            Python 运行日志
├── .local/bin/caddy   脚本自行下载时的默认位置
├── caddy/             证书和运行数据
└── caddy-config/      Caddy 配置目录
```

建议使用当前用户独占的可写目录，避免共享临时目录中的同名文件冲突。临时目录可能随实例重建而清空。需要保留证书时，请将 `APP_PATH` 指向持久化目录。不要把运行文件、私钥或含真实密码的环境文件提交到 Git。

<a id="faq"></a>
## 6. 常见问题

| 现象 | 优先检查 |
| --- | --- |
| 平台提示 `No web app was found` | 检查构建根目录能否直接看到 `app.py` 或 `main.py`。若 ZIP 多一层目录，将工作目录指向源码所在层。确认平台选择了 Python 脚本、Docker 或 ASGI 中的哪种入口 |
| 返回 `503 web_only` | 当前版本已移除此响应。检查是否仍在运行旧版，重新构建镜像并确认 ASGI 指向 `main:app` |
| 配置接口返回 `503 not_ready` | Caddy 还未运行或正在重启。检查下载、模块校验、Caddyfile 验证和端口占用日志 |
| 返回 `401 unauthorized` | 核对用户名 `admin`、密码优先级、最少 8 字符和代理是否转发 `Authorization`。旧的 `API_TOKEN` 已不生效 |
| `/api/mihomo` 没有节点密码 | 这是下载信息接口。读取节点参数请访问 `/api/mihomo.json` |
| 运行状态正常，客户端握手超时 | 核对公网 IP、TCP 放行规则、宿主机到容器的映射，以及客户端是否误连了只转发网页的域名 |
| Mihomo 中端口不正确 | `PORT` 填服务器监听端口，`PUBLIC_SERVER_PORT` 填客户端连接的公网端口 |
| 证书警告或 SNI 错误 | 检查 `SNI` 是否为具体域名、证书是否覆盖该名称、客户端是否信任签发 CA。不要在证书警告页面输入密码 |
| 重启后旧节点认证失败 | 未固定密码时，完整模式会重新生成随机密码。固定 `PW` 后重启并重新导入 YAML |
| FastAPI 自动安装失败 | 检查 pip、网络和目录权限。优先在构建阶段运行 `python3 -m pip install -r requirements.txt` |
| 修改 `main.py` 后 Docker 行为没变 | 重新构建镜像并用 `-e START_FILE=main.py` 启动新容器 |

排查时先确认启动命令，再检查 `/api/status`。分享诊断信息时，请隐去真实密码、授权头、私钥和完整客户端配置。

### Caddy 权限诊断

登录 /api/status 后，若 binary 阶段报告 PermissionError，查看 operation、errno、path 和 target。check_execute 或 execute 表示需要检查文件执行权限、挂载选项或平台子进程策略。write、replace、remove 或 chmod 表示相应文件操作受限。源文件位置由 source_line 标明。显式指定的现有 CADDY_BIN 不能通过检查时，程序会保留原文件并报告错误。仅 main.py 提供以上诊断。
