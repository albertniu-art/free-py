
#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import sys
import json
import time
import socket
import secrets
import logging
import signal
import shutil
import tarfile
import hashlib
import platform
import subprocess
import threading
import urllib.request
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

# ==================== 环境变量配置 ====================
ANYTLS_MODE = os.getenv("ANYTLS_MODE", "ip").strip().lower()
SERVER_HOST = os.getenv("SERVER_HOST", "").strip()
PUBLIC_SERVER_HOST = os.getenv("PUBLIC_SERVER_HOST", "").strip()
PUBLIC_SERVER_PORT = os.getenv("PUBLIC_SERVER_PORT", "").strip()
ANYTLS_PORT = os.getenv("ANYTLS_PORT", "").strip()
SERVER_PORT = os.getenv("SERVER_PORT", "").strip()
PLATFORM_PORT = os.getenv("PORT", "").strip()

LISTEN_HOST = os.getenv("LISTEN_HOST", "0.0.0.0").strip()
WEB_HOST = os.getenv("WEB_HOST", "127.0.0.1").strip()
WEB_PORT = int(os.getenv("WEB_PORT", "8080"))

SNI = os.getenv("SNI", os.getenv("ANYTLS_SNI", "")).strip()
DOMAIN = os.getenv("DOMAIN", "").strip()
PASSWORD = os.getenv("ANYTLS_PASSWORD", os.getenv("PASSWORD", "")).strip()

MIHOMO_SKIP_CERT_VERIFY = os.getenv(
    "MIHOMO_SKIP_CERT_VERIFY", "true"
).strip().lower() in ("1", "true", "yes", "on")

GO_VERSION = os.getenv("GO_VERSION", "").strip()
CADDY_MODULE = os.getenv(
    "CADDY_MODULE",
    "github.com/evaneonf/caddy-anytls"
).strip()
CADDY_VERSION = os.getenv("CADDY_VERSION", "").strip()

BUILD_CADDY_ON_START = os.getenv(
    "BUILD_CADDY_ON_START", "true"
).strip().lower() in ("1", "true", "yes", "on")

BUILD_GOMAXPROCS = os.getenv("BUILD_GOMAXPROCS", "2").strip()
BUILD_GOGC = os.getenv("BUILD_GOGC", "50").strip()

# ==================== 路径配置 ====================
BASE_DIR = Path(__file__).resolve().parent

DATA_DIR = Path(os.getenv(
    "DATA_DIR", str(BASE_DIR / "anytls")
)).expanduser()

CERT_DIR = Path(os.getenv(
    "CERT_DIR", str(BASE_DIR / "certs")
)).expanduser()

CADDYFILE = Path(os.getenv(
    "CADDYFILE", str(DATA_DIR / "Caddyfile")
)).expanduser()

CONFIG_FILE = Path(os.getenv(
    "CONFIG_FILE", str(DATA_DIR / "config.json")
)).expanduser()

MIHOMO_FILE = Path(os.getenv(
    "MIHOMO_FILE", str(DATA_DIR / "mihomo.yaml")
)).expanduser()

LOG_FILE = Path(os.getenv(
    "LOG_FILE", str(DATA_DIR / "app.log")
)).expanduser()

CADDY_BIN = Path(os.getenv(
    "CADDY_BIN", str(DATA_DIR / ".local/bin/caddy")
)).expanduser()

TOOLCHAIN_DIR = Path(os.getenv(
    "TOOLCHAIN_DIR", str(DATA_DIR / "toolchain")
)).expanduser()

GO_ROOT = TOOLCHAIN_DIR / "go"
GO_BIN_DIR = TOOLCHAIN_DIR / "bin"

CADDY_DATA_DIR = Path(os.getenv(
    "CADDY_DATA_DIR", str(DATA_DIR / "caddy")
)).expanduser()

CADDY_CONFIG_DIR = Path(os.getenv(
    "CADDY_CONFIG_DIR", str(DATA_DIR / "caddy-config")
)).expanduser()


def resolve_path(path):
    path = Path(path)
    if not path.is_absolute():
        path = BASE_DIR / path
    return path.resolve()


DATA_DIR = resolve_path(DATA_DIR)
CERT_DIR = resolve_path(CERT_DIR)
CADDYFILE = resolve_path(CADDYFILE)
CONFIG_FILE = resolve_path(CONFIG_FILE)
MIHOMO_FILE = resolve_path(MIHOMO_FILE)
LOG_FILE = resolve_path(LOG_FILE)
CADDY_BIN = resolve_path(CADDY_BIN)
TOOLCHAIN_DIR = resolve_path(TOOLCHAIN_DIR)
GO_ROOT = resolve_path(GO_ROOT)
GO_BIN_DIR = resolve_path(GO_BIN_DIR)
CADDY_DATA_DIR = resolve_path(CADDY_DATA_DIR)
CADDY_CONFIG_DIR = resolve_path(CADDY_CONFIG_DIR)

for directory in (
    DATA_DIR,
    CERT_DIR,
    CADDYFILE.parent,
    CADDY_BIN.parent,
    TOOLCHAIN_DIR,
    CADDY_DATA_DIR,
    CADDY_CONFIG_DIR
):
    directory.mkdir(parents=True, exist_ok=True)

# ==================== 日志配置 ====================
logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler(LOG_FILE, encoding="utf-8")
    ]
)

logger = logging.getLogger("anytls-app")

# ==================== 全局状态 ====================
caddy_process = None
web_server = None
web_thread = None
shutdown_event = threading.Event()


# ==================== 下载工具 ====================
def download_file(url, destination, timeout=300):
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)

    temporary = destination.with_suffix(
        destination.suffix + ".download"
    )

    request = urllib.request.Request(
        url,
        headers={"User-Agent": "single-file-anytls/1.0"}
    )

    logger.info("开始下载：%s", url)

    try:
        with urllib.request.urlopen(
            request, timeout=timeout
        ) as response:
            with temporary.open("wb") as output:
                shutil.copyfileobj(response, output)

        if not temporary.exists() or temporary.stat().st_size < 1024:
            raise RuntimeError("下载文件为空或体积异常。")

        temporary.replace(destination)

    except Exception:
        temporary.unlink(missing_ok=True)
        raise


def run_command(
    command,
    env=None,
    cwd=None,
    timeout=None,
    label="命令"
):
    command = list(map(str, command))

    logger.info("%s：%s", label, " ".join(command))

    try:
        result = subprocess.run(
            command,
            cwd=str(cwd) if cwd else None,
            env=env,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout
        )
    except subprocess.TimeoutExpired as exc:
        output = exc.stdout or ""

        if isinstance(output, bytes):
            output = output.decode("utf-8", "replace")

        raise RuntimeError(
            f"{label}执行超时。\n{output}"
        ) from exc

    if result.stdout:
        for line in result.stdout.rstrip().splitlines():
            logger.info("[%s] %s", label, line)

    if result.returncode != 0:
        raise RuntimeError(
            f"{label}失败，退出码 {result.returncode}。\n"
            f"{result.stdout[-12000:]}"
        )

    return result.stdout


# ==================== 端口和密码 ====================
def get_env_port(value, name):
    if not value:
        return None

    try:
        port = int(value)
    except (TypeError, ValueError):
        raise ValueError(
            f"环境变量 {name} 不是有效端口：{value}"
        )

    if not 1 <= port <= 65535:
        raise ValueError(
            f"环境变量 {name} 端口超出范围：{port}"
        )

    return port


def get_listen_port():
    candidates = (
        (PLATFORM_PORT, "PORT"),
        (ANYTLS_PORT, "ANYTLS_PORT"),
        (SERVER_PORT, "SERVER_PORT")
    )

    for value, name in candidates:
        port = get_env_port(value, name)

        if port is not None:
            logger.info(
                "外部监听端口：%s（来源：%s）",
                port,
                name
            )
            return port

    raise RuntimeError(
        "未检测到监听端口，请配置 PORT、ANYTLS_PORT 或 SERVER_PORT。"
    )


def ensure_password():
    global PASSWORD

    if not PASSWORD:
        PASSWORD = secrets.token_urlsafe(24)

        logger.warning(
            "未设置 ANYTLS_PASSWORD，已生成随机密码。"
            "请保存配置文件中的密码，建议固定设置环境变量。"
        )

    if len(PASSWORD) < 8:
        raise ValueError(
            "AnyTLS 密码长度不能少于 8 个字符。"
        )

    return PASSWORD


def ensure_host_config():
    global DOMAIN

    if ANYTLS_MODE not in ("ip", "domain"):
        raise ValueError(
            "ANYTLS_MODE 仅支持 ip 或 domain。"
        )

    if not SNI:
        raise ValueError(
            "缺少 SNI 配置，请设置 SNI 或 ANYTLS_SNI。"
        )

    if not DOMAIN:
        DOMAIN = SNI

    return DOMAIN


def check_local_port(port, host="127.0.0.1"):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    try:
        sock.settimeout(1)
        return sock.connect_ex((host, int(port))) == 0
    finally:
        sock.close()


def write_json(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    temporary = path.with_suffix(path.suffix + ".tmp")

    with temporary.open("w", encoding="utf-8") as file:
        json.dump(
            data,
            file,
            ensure_ascii=False,
            indent=2
        )

    temporary.replace(path)


def get_public_ip():
    urls = (
        "https://api.ipify.org",
        "https://ipv4.icanhazip.com",
        "https://ifconfig.me/ip"
    )

    for url in urls:
        try:
            request = urllib.request.Request(
                url,
                headers={"User-Agent": "Mozilla/5.0"}
            )

            with urllib.request.urlopen(
                request, timeout=5
            ) as response:
                result = response.read().decode(
                    "utf-8"
                ).strip()

            socket.inet_aton(result)
            return result

        except Exception as exc:
            logger.debug(
                "获取公网 IPv4 失败（%s）：%s",
                url,
                exc
            )

    return ""


# ==================== Go 工具链安装 ====================
def detect_go_arch():
    machine = platform.machine().lower()

    mapping = {
        "x86_64": "amd64",
        "amd64": "amd64",
        "aarch64": "arm64",
        "arm64": "arm64"
    }

    if machine not in mapping:
        raise RuntimeError(
            f"不支持当前 CPU 架构：{machine}。"
            "仅支持 Linux amd64/arm64。"
        )

    if sys.platform != "linux":
        raise RuntimeError(
            "自动构建目前仅支持 Linux。"
        )

    return mapping[machine]


def get_go_release():
    arch = detect_go_arch()

    if GO_VERSION:
        version = GO_VERSION

        if not version.startswith("go"):
            version = "go" + version

        filename = f"{version}.linux-{arch}.tar.gz"

        return {
            "version": version,
            "filename": filename,
            "url": "https://go.dev/dl/" + filename,
            "sha256": ""
        }

    request = urllib.request.Request(
        "https://go.dev/dl/?mode=json",
        headers={"User-Agent": "single-file-anytls/1.0"}
    )

    with urllib.request.urlopen(
        request, timeout=30
    ) as response:
        releases = json.loads(
            response.read().decode("utf-8")
        )

    for release in releases:
        if not release.get("stable"):
            continue

        for item in release.get("files", []):
            if (
                item.get("os") == "linux"
                and item.get("arch") == arch
                and item.get("kind") == "archive"
            ):
                return {
                    "version": release["version"],
                    "filename": item["filename"],
                    "url": "https://go.dev/dl/" + item["filename"],
                    "sha256": item.get("sha256", "")
                }

    raise RuntimeError(
        "无法从 Go 官方获取适用于当前架构的稳定版。"
    )


def sha256_file(path):
    digest = hashlib.sha256()

    with open(path, "rb") as source:
        for chunk in iter(
            lambda: source.read(1024 * 1024),
            b""
        ):
            digest.update(chunk)

    return digest.hexdigest()


def install_go():
    go_binary = GO_ROOT / "bin" / "go"

    if go_binary.exists():
        try:
            run_command(
                [go_binary, "version"],
                timeout=15,
                label="检查 Go"
            )
            return go_binary
        except Exception:
            logger.warning(
                "已有 Go 工具链不可用，重新安装。"
            )

    release = get_go_release()

    archive = TOOLCHAIN_DIR / release["filename"]

    download_file(
        release["url"],
        archive,
        timeout=300
    )

    expected = release.get("sha256")

    if expected:
        actual = sha256_file(archive)

        if actual.lower() != expected.lower():
            archive.unlink(missing_ok=True)

            raise RuntimeError(
                "Go 工具链 SHA256 校验失败。"
            )

        logger.info(
            "Go 工具链 SHA256 校验通过。"
        )

    extract_root = TOOLCHAIN_DIR / "go-extract"

    shutil.rmtree(
        extract_root,
        ignore_errors=True
    )

    extract_root.mkdir(
        parents=True,
        exist_ok=True
    )

    logger.info(
        "解压 Go 工具链：%s",
        release["version"]
    )

    with tarfile.open(archive, "r:gz") as tar:
        for member in tar.getmembers():
            target = (
                extract_root / member.name
            ).resolve()

            if (
                extract_root.resolve() not in target.parents
                and target != extract_root.resolve()
            ):
                raise RuntimeError(
                    "Go 压缩包包含异常路径，拒绝解压。"
                )

        tar.extractall(extract_root)

    extracted_go = extract_root / "go"

    if not (extracted_go / "bin/go").exists():
        raise RuntimeError(
            "Go 压缩包解压后未找到 go/bin/go。"
        )

    shutil.rmtree(
        GO_ROOT,
        ignore_errors=True
    )

    extracted_go.rename(GO_ROOT)

    shutil.rmtree(
        extract_root,
        ignore_errors=True
    )

    archive.unlink(missing_ok=True)

    run_command(
        [go_binary, "version"],
        timeout=15,
        label="验证 Go"
    )

    return go_binary


# ==================== 自动编译 Caddy AnyTLS ====================
def build_caddy_binary():
    if CADDY_BIN.exists() and os.access(
        CADDY_BIN, os.X_OK
    ):
        try:
            modules = run_command(
                [CADDY_BIN, "list-modules"],
                timeout=30,
                label="检查 Caddy 模块"
            )

            if "anytls" in modules.lower():
                logger.info(
                    "已找到带 AnyTLS 插件的 Caddy。"
                )
                return CADDY_BIN

        except Exception as exc:
            logger.warning(
                "现有 Caddy 检查失败：%s",
                exc
            )

    if not BUILD_CADDY_ON_START:
        raise RuntimeError(
            "没有可用的 AnyTLS Caddy，"
            "且 BUILD_CADDY_ON_START=false。"
        )

    logger.warning(
        "首次启动需要下载 Go 并编译 Caddy AnyTLS。"
        "该步骤会消耗较多 CPU、内存、磁盘和网络流量。"
    )

    go_binary = install_go()

    GO_BIN_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    env = os.environ.copy()

    env["GOROOT"] = str(GO_ROOT)
    env["GOPATH"] = str(TOOLCHAIN_DIR / "gopath")
    env["GOBIN"] = str(GO_BIN_DIR)
    env["GOCACHE"] = str(TOOLCHAIN_DIR / "gocache")
    env["GOMODCACHE"] = str(TOOLCHAIN_DIR / "gomodcache")

    env["PATH"] = (
        str(GO_BIN_DIR)
        + os.pathsep
        + str(GO_ROOT / "bin")
        + os.pathsep
        + env.get("PATH", "")
    )

    env["GOPROXY"] = env.get(
        "GOPROXY",
        "https://proxy.golang.org,direct"
    )

    env["GOSUMDB"] = env.get(
        "GOSUMDB",
        "sum.golang.org"
    )

    env["GOMAXPROCS"] = BUILD_GOMAXPROCS
    env["GOGC"] = BUILD_GOGC
    env["CGO_ENABLED"] = "0"

    xcaddy_binary = GO_BIN_DIR / "xcaddy"

    if not xcaddy_binary.exists():
        run_command(
            [
                go_binary,
                "install",
                "github.com/caddyserver/xcaddy/cmd/xcaddy@latest"
            ],
            env=env,
            cwd=DATA_DIR,
            timeout=1800,
            label="安装 xcaddy"
        )

    temporary_binary = CADDY_BIN.with_name(
        "caddy.building"
    )

    temporary_binary.unlink(missing_ok=True)

    command = [
        xcaddy_binary,
        "build"
    ]

    if CADDY_VERSION:
        command.append(CADDY_VERSION)

    command.extend([
        "--with",
        CADDY_MODULE,
        "--output",
        temporary_binary
    ])

    run_command(
        command,
        env=env,
        cwd=DATA_DIR,
        timeout=int(
            os.getenv("CADDY_BUILD_TIMEOUT", "3600")
        ),
        label="编译 Caddy AnyTLS"
    )

    if not temporary_binary.exists():
        raise RuntimeError(
            "编译结束，但没有生成 Caddy 二进制文件。"
        )

    temporary_binary.chmod(0o755)

    modules = run_command(
        [temporary_binary, "list-modules"],
        env=env,
        timeout=30,
        label="验证 Caddy 插件"
    )

    if "anytls" not in modules.lower():
        temporary_binary.unlink(missing_ok=True)

        raise RuntimeError(
            "编译出的 Caddy 未发现 AnyTLS 模块，"
            "请检查 CADDY_MODULE。"
        )

    temporary_binary.replace(CADDY_BIN)
    CADDY_BIN.chmod(0o755)

    logger.info(
        "Caddy AnyTLS 编译完成：%s",
        CADDY_BIN
    )

    return CADDY_BIN

# ==================== Caddy 环境变量 ====================
def write_caddy_environment(listen_port):
    os.environ["LISTEN_HOST"] = LISTEN_HOST
    os.environ["LISTEN_PORT"] = str(listen_port)
    os.environ["WEB_HOST"] = WEB_HOST
    os.environ["WEB_PORT"] = str(WEB_PORT)
    os.environ["DOMAIN"] = DOMAIN
    os.environ["ANYTLS_SNI"] = SNI
    os.environ["ANYTLS_PASSWORD"] = ensure_password()

    os.environ["XDG_DATA_HOME"] = str(CADDY_DATA_DIR)
    os.environ["XDG_CONFIG_HOME"] = str(CADDY_CONFIG_DIR)


# ==================== 自动生成 Caddyfile ====================
def generate_caddyfile(listen_port):
    write_caddy_environment(listen_port)

    content = f'''{{
    servers :{listen_port} {{
        listener_wrappers {{
            anytls {{
                sni {SNI}
                user default {ensure_password()}
            }}
        }}
    }}
}}

{DOMAIN}:{listen_port} {{
    tls internal
    reverse_proxy {WEB_HOST}:{WEB_PORT}
}}
'''

    CADDYFILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    temporary = CADDYFILE.with_suffix(
        CADDYFILE.suffix + ".tmp"
    )

    temporary.write_text(
        content,
        encoding="utf-8"
    )

    temporary.replace(CADDYFILE)

    logger.info(
        "Caddyfile 已自动生成：%s",
        CADDYFILE
    )

    return CADDYFILE


# ==================== 服务器地址处理 ====================
def get_server_host():
    if PUBLIC_SERVER_HOST:
        return PUBLIC_SERVER_HOST

    if SERVER_HOST:
        return SERVER_HOST

    public_ip = get_public_ip()

    if public_ip:
        return public_ip

    return DOMAIN


def get_server_port(listen_port):
    if PUBLIC_SERVER_PORT:
        return get_env_port(
            PUBLIC_SERVER_PORT,
            "PUBLIC_SERVER_PORT"
        )

    return listen_port


def get_connection_info(listen_port):
    return {
        "server": get_server_host(),
        "port": get_server_port(listen_port),
        "password": ensure_password(),
        "sni": SNI,
        "domain": DOMAIN,
        "mode": ANYTLS_MODE
    }


# ==================== Mihomo 配置生成 ====================
def generate_mihomo_config(listen_port):
    connection = get_connection_info(listen_port)

    def yaml_quote(value):
        return json.dumps(
            str(value),
            ensure_ascii=False
        )

    content = f'''mixed-port: 7890
allow-lan: false
mode: rule
log-level: info
proxies:
  - name: "AnyTLS-Server"
    type: anytls
    server: {yaml_quote(connection["server"])}
    port: {connection["port"]}
    password: {yaml_quote(connection["password"])}
    sni: {yaml_quote(connection["sni"])}
    skip-cert-verify: {"true" if MIHOMO_SKIP_CERT_VERIFY else "false"}
proxy-groups:
  - name: "Proxy"
    type: select
    proxies:
      - "AnyTLS-Server"
      - DIRECT
rules:
  - MATCH,Proxy
'''

    MIHOMO_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    temporary = MIHOMO_FILE.with_suffix(
        MIHOMO_FILE.suffix + ".tmp"
    )

    temporary.write_text(
        content,
        encoding="utf-8"
    )

    temporary.replace(MIHOMO_FILE)

    logger.info(
        "Mihomo 配置已生成：%s",
        MIHOMO_FILE
    )

    if MIHOMO_SKIP_CERT_VERIFY:
        logger.warning(
            "Mihomo skip-cert-verify=true："
            "连接仍加密，但不会验证服务器证书身份。"
        )

    return MIHOMO_FILE


# ==================== JSON 配置生成 ====================
def generate_configs(listen_port):
    connection = get_connection_info(listen_port)

    config = {
        "mode": connection["mode"],
        "server": connection["server"],
        "port": connection["port"],
        "password": connection["password"],
        "sni": connection["sni"],
        "domain": connection["domain"],
        "web_port": WEB_PORT,
        "mihomo_config": str(MIHOMO_FILE),
        "caddyfile": str(CADDYFILE),
        "caddy_binary": str(CADDY_BIN)
    }

    write_json(CONFIG_FILE, config)

    generate_mihomo_config(listen_port)

    logger.info(
        "AnyTLS JSON 配置已生成：%s",
        CONFIG_FILE
    )

    return config


# ==================== Caddy 检查 ====================
def check_caddy_binary():
    if not CADDY_BIN.exists():
        raise FileNotFoundError(
            f"Caddy 二进制文件不存在：{CADDY_BIN}"
        )

    if not CADDY_BIN.is_file():
        raise RuntimeError(
            f"Caddy 路径不是文件：{CADDY_BIN}"
        )

    if not os.access(CADDY_BIN, os.X_OK):
        CADDY_BIN.chmod(
            CADDY_BIN.stat().st_mode | 0o111
        )

    return CADDY_BIN


def validate_caddyfile():
    command = [
        check_caddy_binary(),
        "validate",
        "--config",
        CADDYFILE,
        "--adapter",
        "caddyfile"
    ]

    run_command(
        command,
        env=os.environ.copy(),
        cwd=BASE_DIR,
        timeout=60,
        label="验证 Caddyfile"
    )

    logger.info(
        "Caddy 配置验证通过。"
    )


# ==================== Web 页面处理 ====================
class WebHandler(BaseHTTPRequestHandler):

    def log_message(self, format_string, *args):
        logger.info(
            "Web: " + format_string,
            *args
        )

    def send_response_content(
        self,
        status_code,
        content,
        content_type="text/html; charset=utf-8"
    ):
        if isinstance(content, str):
            content = content.encode("utf-8")

        self.send_response(status_code)

        self.send_header(
            "Content-Type",
            content_type
        )

        self.send_header(
            "Content-Length",
            str(len(content))
        )

        self.send_header(
            "Cache-Control",
            "no-store"
        )

        self.end_headers()

        if self.command != "HEAD":
            self.wfile.write(content)

    def do_GET(self):
        path = urlparse(self.path).path

        if path == "/api/status":
            self.handle_status()

        elif path in ("/py", "/py/"):
            self.handle_python_page()

        elif path == "/":
            self.handle_index()

        else:
            self.send_response_content(
                404,
                "404 Not Found",
                "text/plain; charset=utf-8"
            )

    def handle_index(self):
        html = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AnyTLS 服务</title>
<style>
body{font-family:Arial,sans-serif;max-width:760px;margin:50px auto;padding:20px;line-height:1.7;color:#333}
.card{padding:24px;border:1px solid #ddd;border-radius:12px}
a{color:#1677ff;text-decoration:none}
.status{color:green;font-weight:bold}
</style>
</head>
<body>
<div class="card">
<h2>AnyTLS 服务运行中</h2>
<p class="status">服务状态：正常</p>
<p>AnyTLS 服务端已经启动。</p>
<p><a href="/py">Python 服务页面</a></p>
<p><a href="/api/status">查看 API 状态</a></p>
</div>
</body>
</html>"""

        self.send_response_content(
            200,
            html
        )

    def handle_python_page(self):
        html = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Python 服务</title>
<style>
body{font-family:Arial,sans-serif;max-width:760px;margin:50px auto;padding:20px;line-height:1.7;color:#333}
.card{padding:24px;border:1px solid #ddd;border-radius:12px}
</style>
</head>
<body>
<div class="card">
<h2>Python Web 服务</h2>
<p>Python HTTP 服务正在运行。</p>
<p><a href="/">返回首页</a></p>
<p><a href="/api/status">查看服务状态</a></p>
</div>
</body>
</html>"""

        self.send_response_content(
            200,
            html
        )

    def handle_status(self):
        data = {
            "status": "running",
            "service": "anytls",
            "web": "running",
            "mode": ANYTLS_MODE,
            "listen_port": os.getenv(
                "LISTEN_PORT",
                ""
            ),
            "web_port": WEB_PORT,
            "caddy_pid": (
                caddy_process.pid
                if caddy_process else None
            ),
            "timestamp": int(time.time())
        }

        self.send_response_content(
            200,
            json.dumps(
                data,
                ensure_ascii=False
            ),
            "application/json; charset=utf-8"
        )

    def do_HEAD(self):
        path = urlparse(self.path).path

        if path in (
            "/",
            "/py",
            "/py/",
            "/api/status"
        ):
            self.send_response(200)

            self.send_header(
                "Cache-Control",
                "no-store"
            )

            self.end_headers()

        else:
            self.send_response(404)
            self.end_headers()


# ==================== Python Web 服务启动 ====================
def start_web_server():
    global web_server, web_thread

    if web_server is not None:
        return web_server

    if check_local_port(WEB_PORT, WEB_HOST):
        raise RuntimeError(
            f"Python Web 端口 {WEB_HOST}:{WEB_PORT} 已被占用。"
        )

    web_server = ThreadingHTTPServer(
        (WEB_HOST, WEB_PORT),
        WebHandler
    )

    web_server.daemon_threads = True

    web_thread = threading.Thread(
        target=web_server.serve_forever,
        name="python-web-server",
        daemon=True
    )

    web_thread.start()

    logger.info(
        "Python Web 服务已启动：%s:%s",
        WEB_HOST,
        WEB_PORT
    )

    return web_server


def stop_web_server():
    global web_server, web_thread

    if web_server is not None:
        try:
            web_server.shutdown()
            web_server.server_close()

        except Exception as exc:
            logger.warning(
                "停止 Python Web 服务异常：%s",
                exc
            )

        web_server = None

    if web_thread is not None and web_thread.is_alive():
        web_thread.join(timeout=5)

    web_thread = None

    logger.info(
        "Python Web 服务已停止。"
    )

# ==================== Caddy 启动 ====================
def start_caddy():
    global caddy_process

    caddy_bin = check_caddy_binary()

    command = [
        str(caddy_bin),
        "run",
        "--config",
        str(CADDYFILE),
        "--adapter",
        "caddyfile"
    ]

    env = os.environ.copy()

    env["XDG_DATA_HOME"] = str(CADDY_DATA_DIR)
    env["XDG_CONFIG_HOME"] = str(CADDY_CONFIG_DIR)

    try:
        caddy_process = subprocess.Popen(
            command,
            cwd=str(BASE_DIR),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1
        )

    except OSError as exc:
        raise RuntimeError(
            f"Caddy 启动失败：{exc}"
        ) from exc

    logger.info(
        "Caddy 已启动，PID：%s",
        caddy_process.pid
    )

    return caddy_process


# ==================== Caddy 日志监控 ====================
def monitor_caddy_output(process):
    if process.stdout is None:
        return

    try:
        for line in process.stdout:
            line = line.rstrip()

            if line:
                logger.info(
                    "[Caddy] %s",
                    line
                )

            if shutdown_event.is_set():
                break

    except Exception as exc:
        logger.warning(
            "读取 Caddy 日志异常：%s",
            exc
        )


# ==================== Caddy 停止 ====================
def stop_caddy():
    global caddy_process

    if caddy_process is None:
        return

    if caddy_process.poll() is None:
        logger.info(
            "正在停止 Caddy..."
        )

        try:
            caddy_process.terminate()
            caddy_process.wait(timeout=10)

        except subprocess.TimeoutExpired:
            logger.warning(
                "Caddy 未及时退出，尝试强制结束。"
            )

            caddy_process.kill()
            caddy_process.wait(timeout=5)

        except Exception as exc:
            logger.warning(
                "停止 Caddy 时发生异常：%s",
                exc
            )

    caddy_process = None

    logger.info(
        "Caddy 已停止。"
    )


# ==================== Caddy 进程监督 ====================
def supervise_caddy():
    global caddy_process

    restart_delay = 3
    max_restart_delay = 60

    while not shutdown_event.is_set():

        if caddy_process is None:
            break

        return_code = caddy_process.poll()

        if return_code is None:
            time.sleep(2)
            continue

        if shutdown_event.is_set():
            break

        logger.error(
            "Caddy 进程退出，退出码：%s",
            return_code
        )

        logger.info(
            "%s 秒后尝试重新启动 Caddy。",
            restart_delay
        )

        if shutdown_event.wait(restart_delay):
            break

        try:
            start_caddy()

            threading.Thread(
                target=monitor_caddy_output,
                args=(caddy_process,),
                name="caddy-log-monitor",
                daemon=True
            ).start()

            restart_delay = 3

        except Exception as exc:
            logger.error(
                "Caddy 重启失败：%s",
                exc
            )

            restart_delay = min(
                restart_delay * 2,
                max_restart_delay
            )


# ==================== 程序退出处理 ====================
def stop_all(signum=None, frame=None):
    if shutdown_event.is_set():
        return

    logger.info(
        "收到退出信号，正在关闭服务..."
    )

    shutdown_event.set()

    stop_web_server()
    stop_caddy()

    logger.info(
        "服务已全部停止。"
    )


# ==================== 信号注册 ====================
def register_signals():
    signal.signal(
        signal.SIGTERM,
        stop_all
    )

    signal.signal(
        signal.SIGINT,
        stop_all
    )


# ==================== 启动流程 ====================
def main():
    global caddy_process

    try:
        logger.info(
            "======================================"
        )

        logger.info(
            "单文件 AnyTLS 服务启动中..."
        )

        logger.info(
            "项目目录：%s",
            BASE_DIR
        )

        logger.info(
            "数据目录：%s",
            DATA_DIR
        )

        logger.info(
            "======================================"
        )

        register_signals()

        # 1. 获取外部监听端口
        listen_port = get_listen_port()

        # 2. 检查密码、SNI 和域名
        ensure_password()
        ensure_host_config()

        # 3. 检查端口冲突
        if listen_port == WEB_PORT:
            raise RuntimeError(
                "AnyTLS 外部监听端口与 Python Web 内部端口相同，"
                "请调整 WEB_PORT。"
            )

        if check_local_port(WEB_PORT, WEB_HOST):
            raise RuntimeError(
                f"Python Web 端口 {WEB_HOST}:{WEB_PORT} 已被占用。"
            )

        # 4. 自动下载 Go、安装 xcaddy、编译 Caddy AnyTLS
        build_caddy_binary()

        # 5. 自动生成 Caddyfile
        generate_caddyfile(listen_port)

        # 6. 自动生成服务端和 Mihomo 配置
        generate_configs(listen_port)

        # 7. 验证 Caddy 配置
        validate_caddyfile()

        # 8. 启动 Python Web
        start_web_server()

        # 9. 启动 Caddy
        start_caddy()

        # 10. 启动 Caddy 日志监控
        threading.Thread(
            target=monitor_caddy_output,
            args=(caddy_process,),
            name="caddy-log-monitor",
            daemon=True
        ).start()

        logger.info(
            "======================================"
        )

        logger.info(
            "AnyTLS 服务启动完成。"
        )

        logger.info(
            "外部监听地址：%s:%s",
            LISTEN_HOST,
            listen_port
        )

        logger.info(
            "Python Web 地址：%s:%s",
            WEB_HOST,
            WEB_PORT
        )

        logger.info(
            "Web 首页：/"
        )

        logger.info(
            "Python 页面：/py"
        )

        logger.info(
            "状态接口：/api/status"
        )

        logger.info(
            "Caddyfile：%s",
            CADDYFILE
        )

        logger.info(
            "Mihomo 配置：%s",
            MIHOMO_FILE
        )

        logger.info(
            "JSON 配置：%s",
            CONFIG_FILE
        )

        logger.info(
            "======================================"
        )

        # 11. 监督 Caddy 进程
        supervise_caddy()

    except KeyboardInterrupt:
        logger.info(
            "收到键盘中断。"
        )

    except Exception as exc:
        logger.exception(
            "程序启动或运行失败：%s",
            exc
        )

        raise

    finally:
        stop_all()


# ==================== 程序入口 ====================
if __name__ == "__main__":
    main()
