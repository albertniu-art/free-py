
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
import urllib.parse
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

# ============================================================
# 0. 用户配置区：所有需要修改的参数集中在这里
# ============================================================
# ---------- 密码配置 ----------
# 留空：自动生成随机密码
PASSWORD = ""
# ---------- 连接模式 ----------
# ip：纯 IP 模式
ANYTLS_MODE = "ip"
# domain：域名 + SNI 模式
DOMAIN = ""
# ---------- SNI ----------
# 可修改
SNI = "docs.microsoft.com"
# ---------- caddy日志级别 ----------
# DEBUG、INFO、WARN、ERROR ，可以设置默认INFO
CADDY_LOG_LEVEL = "ERROR"

# ============================================================
ANYTLS_MODE = os.getenv("ANYTLS_MODE", ANYTLS_MODE).strip().lower()
SERVER_HOST = os.getenv("SERVER_HOST", "").strip()
PUBLIC_SERVER_HOST = os.getenv("PUBLIC_SERVER_HOST", "").strip()
PUBLIC_SERVER_PORT = os.getenv("PUBLIC_SERVER_PORT", "").strip()
ANYTLS_PORT = os.getenv("ANYTLS_PORT", "").strip()
SERVER_PORT = os.getenv("SERVER_PORT", "").strip()
PLATFORM_PORT = os.getenv("PORT", "").strip()
LISTEN_HOST = os.getenv("LISTEN_HOST", "0.0.0.0").strip()
WEB_HOST = os.getenv("WEB_HOST", "127.0.0.1").strip()
WEB_PORT = int(os.getenv("WEB_PORT", "8080"))
SNI = os.getenv("SNI", os.getenv("ANYTLS_SNI", SNI)).strip()
DOMAIN = os.getenv("DOMAIN", DOMAIN).strip()
PASSWORD = os.getenv("ANYTLS_PASSWORD", os.getenv("PASSWORD", PASSWORD)).strip()
MIHOMO_SKIP_CERT_VERIFY = os.getenv("MIHOMO_SKIP_CERT_VERIFY", "true").strip().lower() in ("1", "true", "yes", "on")
CADDY_IMAGE = os.getenv("CADDY_IMAGE", "ghcr.io/evaneonf/caddy-anytls").strip()
CADDY_IMAGE_TAG = os.getenv("CADDY_IMAGE_TAG", "latest").strip()
BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.getenv("DATA_DIR", str(BASE_DIR / "anytls"))).expanduser()
CERT_DIR = Path(os.getenv("CERT_DIR", str(BASE_DIR / "certs"))).expanduser()
CADDYFILE = Path(os.getenv("CADDYFILE", str(DATA_DIR / "Caddyfile"))).expanduser()
CONFIG_FILE = Path(os.getenv("CONFIG_FILE", str(DATA_DIR / "config.json"))).expanduser()
MIHOMO_FILE = Path(os.getenv("MIHOMO_FILE", str(DATA_DIR / "mihomo.yaml"))).expanduser()
LOG_FILE = Path(os.getenv("LOG_FILE", str(DATA_DIR / "app.log"))).expanduser()
CADDY_BIN = Path(os.getenv("CADDY_BIN", str(DATA_DIR / ".local/bin/caddy"))).expanduser()
CADDY_DATA_DIR = Path(os.getenv("CADDY_DATA_DIR", str(DATA_DIR / "caddy"))).expanduser()
CADDY_CONFIG_DIR = Path(os.getenv("CADDY_CONFIG_DIR", str(DATA_DIR / "caddy-config"))).expanduser()
CADDY_LOG_LEVEL = os.getenv("CADDY_LOG_LEVEL", CADDY_LOG_LEVEL).upper() 
if CADDY_LOG_LEVEL == "DEBUG":
    log_config = "    debug\n"
else:
    log_config = f'''    log {{
        level {CADDY_LOG_LEVEL}
        output stderr
    }}
'''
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
CADDY_DATA_DIR = resolve_path(CADDY_DATA_DIR)
CADDY_CONFIG_DIR = resolve_path(CADDY_CONFIG_DIR)
for directory in (DATA_DIR, CERT_DIR, CADDYFILE.parent, CADDY_BIN.parent, CADDY_DATA_DIR, CADDY_CONFIG_DIR):
    directory.mkdir(parents=True, exist_ok=True)
logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO").upper(), format="%(asctime)s [%(levelname)s] %(message)s", handlers=[logging.StreamHandler(sys.stdout), logging.FileHandler(LOG_FILE, encoding="utf-8")])
logger = logging.getLogger("anytls-app")
caddy_process = None
web_server = None
web_thread = None
shutdown_event = threading.Event()
def http_request(url, headers=None, timeout=60):
    request_headers = {"User-Agent": "single-file-anytls/2.0"}
    if headers:
        request_headers.update(headers)
    request = urllib.request.Request(url, headers=request_headers)
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read()
def download_to_file(url, destination, headers=None, timeout=600):
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(destination.name + ".download")
    request_headers = {"User-Agent": "single-file-anytls/2.0"}
    if headers:
        request_headers.update(headers)
    request = urllib.request.Request(url, headers=request_headers)
    logger.info("开始下载：%s", url)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response, temporary.open("wb") as output:
            shutil.copyfileobj(response, output)
        if not temporary.exists() or temporary.stat().st_size < 1024:
            raise RuntimeError("下载文件为空或体积异常。")
        temporary.replace(destination)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise
def run_command(command, env=None, cwd=None, timeout=None, label="命令"):
    command = list(map(str, command))
    logger.info("%s：%s", label, " ".join(command))
    try:
        result = subprocess.run(command, cwd=str(cwd) if cwd else None, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        output = exc.stdout or ""
        if isinstance(output, bytes):
            output = output.decode("utf-8", "replace")
        raise RuntimeError(f"{label}执行超时。\n{output}") from exc
    if result.stdout:
        for line in result.stdout.rstrip().splitlines():
            logger.info("[%s] %s", label, line)
    if result.returncode != 0:
        raise RuntimeError(f"{label}失败，退出码 {result.returncode}。\n{result.stdout[-12000:]}")
    return result.stdout
def get_env_port(value, name):
    if not value:
        return None
    try:
        port = int(value)
    except (TypeError, ValueError):
        raise ValueError(f"环境变量 {name} 不是有效端口：{value}")
    if not 1 <= port <= 65535:
        raise ValueError(f"环境变量 {name} 端口超出范围：{port}")
    return port
def get_listen_port():
    # 1. 按优先级读取环境变量
    for value, name in (
        (PLATFORM_PORT, "PORT"),
        (ANYTLS_PORT, "ANYTLS_PORT"),
        (SERVER_PORT, "SERVER_PORT")
    ):
        port = get_env_port(value, name)
        if port is not None:
            logger.info("外部监听端口：%s（来源：%s）", port, name)
            return port
    # 2. 没有配置环境变量，自动申请空闲端口
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind((LISTEN_HOST, 0))
            port = sock.getsockname()[1]
        logger.warning("未检测到环境变量端口，自动分配空闲端口：%s", port)
        logger.warning("注意：自动分配的端口不一定被云平台映射到公网。")
        return port
    except OSError as exc:
        raise RuntimeError(f"自动获取空闲端口失败：{exc}") from exc
def ensure_password():
    global PASSWORD
    if not PASSWORD:
        PASSWORD = secrets.token_urlsafe(24)
        logger.warning("未设置 ANYTLS_PASSWORD，已生成随机密码。本次密码已写入配置文件；建议在平台固定设置 ANYTLS_PASSWORD。")
    if len(PASSWORD) < 8:
        raise ValueError("AnyTLS 密码长度不能少于 8 个字符。")
    return PASSWORD
def ensure_host_config():
    global DOMAIN
    if ANYTLS_MODE not in ("ip", "domain"):
        raise ValueError("ANYTLS_MODE 仅支持 ip 或 domain。")
    if not SNI:
        raise ValueError("缺少 SNI 配置，请设置 SNI 或 ANYTLS_SNI。")
    if not DOMAIN:
        DOMAIN = SNI
    if any(ch.isspace() for ch in SNI) or any(ch.isspace() for ch in DOMAIN):
        raise ValueError("SNI 和 DOMAIN 不能包含空白字符。")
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
        json.dump(data, file, ensure_ascii=False, indent=2)
    temporary.replace(path)
def get_public_ip():
    for url in ("https://api.ipify.org", "https://ipv4.icanhazip.com", "https://ifconfig.me/ip"):
        try:
            result = http_request(url, timeout=5).decode("utf-8").strip()
            socket.inet_aton(result)
            return result
        except Exception as exc:
            logger.debug("获取公网 IPv4 失败（%s）：%s", url, exc)
    return ""
def detect_image_arch():
    machine = platform.machine().lower()
    mapping = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}
    if sys.platform != "linux":
        raise RuntimeError("预编译 Caddy 镜像提取目前仅支持 Linux。")
    if machine not in mapping:
        raise RuntimeError(f"不支持当前 CPU 架构：{machine}，仅支持 Linux amd64/arm64。")
    return mapping[machine]
def get_registry_token(repository):
    query = urllib.parse.urlencode({"scope": f"repository:{repository}:pull", "service": "ghcr.io"})
    token_url = f"https://ghcr.io/token?{query}"
    data = json.loads(http_request(token_url, timeout=30).decode("utf-8"))
    token = data.get("token") or data.get("access_token")
    if not token:
        raise RuntimeError("GHCR 未返回镜像下载令牌。")
    return token
def get_image_manifest(repository, tag, token, arch):
    url = f"https://ghcr.io/v2/{repository}/manifests/{urllib.parse.quote(tag, safe='')}"
    accept = ", ".join(("application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json", "application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json"))
    headers = {"Authorization": f"Bearer {token}", "Accept": accept}
    manifest = json.loads(http_request(url, headers=headers, timeout=60).decode("utf-8"))
    if "manifests" in manifest:
        selected = None
        for item in manifest["manifests"]:
            descriptor = item.get("platform", {})
            if descriptor.get("os") == "linux" and descriptor.get("architecture") == arch:
                selected = item
                break
        if not selected:
            raise RuntimeError(f"镜像没有提供 linux/{arch} 版本。")
        digest = selected.get("digest")
        if not digest:
            raise RuntimeError("镜像架构清单缺少 digest。")
        manifest = json.loads(http_request(f"https://ghcr.io/v2/{repository}/manifests/{digest}", headers=headers, timeout=60).decode("utf-8"))
    if not manifest.get("layers"):
        raise RuntimeError("GHCR 镜像清单中没有 layers。")
    return manifest
def extract_caddy_from_layer(layer_path, destination):
    found = False
    with tarfile.open(layer_path, mode="r|*") as archive:
        for member in archive:
            normalized = member.name.lstrip("./")
            if normalized not in ("usr/bin/caddy", "bin/caddy"):
                continue
            if not member.isfile():
                continue
            source = archive.extractfile(member)
            if source is None:
                continue
            temporary = destination.with_name(destination.name + ".extracting")
            with source, temporary.open("wb") as output:
                shutil.copyfileobj(source, output)
            temporary.chmod(0o755)
            temporary.replace(destination)
            found = True
    return found
def sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)
    return "sha256:" + digest.hexdigest()
def download_prebuilt_caddy():
    if CADDY_BIN.exists() and os.access(CADDY_BIN, os.X_OK):
        try:
            modules = run_command([CADDY_BIN, "list-modules"], timeout=30, label="检查现有 Caddy 模块")
            if "anytls" in modules.lower():
                logger.info("已找到可用的预编译 Caddy AnyTLS。")
                return CADDY_BIN
            logger.warning("现有 Caddy 不包含 AnyTLS 模块，将重新下载。")
        except Exception as exc:
            logger.warning("现有 Caddy 检查失败，将重新下载：%s", exc)
    repository = CADDY_IMAGE.removeprefix("ghcr.io/").strip("/")
    if "/" not in repository:
        raise ValueError("CADDY_IMAGE 必须是 ghcr.io 下的完整镜像路径。")
    arch = detect_image_arch()
    logger.info("准备下载预编译 Caddy AnyTLS：%s:%s（linux/%s）", repository, CADDY_IMAGE_TAG, arch)
    token = get_registry_token(repository)
    manifest = get_image_manifest(repository, CADDY_IMAGE_TAG, token, arch)
    headers = {"Authorization": f"Bearer {token}"}
    temporary_layer = DATA_DIR / "caddy-image-layer.tmp"
    extracted = False
    extracted_layers = []
    empty_layer_digest = "sha256:4f4fb700ef54461cfa02571ae0db9a0dc1e0cdb5577484a6d75e68dc38e8acc1"
    CADDY_BIN.unlink(missing_ok=True)
    for index, layer in enumerate(manifest["layers"], 1):
        digest = layer.get("digest", "")
        if "size" not in layer:
            raise RuntimeError(f"镜像层缺少 size 字段：{digest}")
        layer_size = int(layer["size"])
        if digest == empty_layer_digest or layer_size == 0:
            logger.info("跳过空镜像层 %s/%s：%s", index, len(manifest["layers"]), digest)
            continue
        if not digest.startswith("sha256:"):
            raise RuntimeError(f"不支持的镜像层摘要格式：{digest}")
        blob_url = f"https://ghcr.io/v2/{repository}/blobs/{digest}"
        logger.info("读取 Caddy 镜像层 %s/%s：%s，大小：%s 字节", index, len(manifest["layers"]), digest, layer_size)
        download_to_file(blob_url, temporary_layer, headers=headers, timeout=900)
        actual_size = temporary_layer.stat().st_size
        if actual_size != layer_size:
            temporary_layer.unlink(missing_ok=True)
            raise RuntimeError(f"镜像层大小校验失败：期望 {layer_size}，实际 {actual_size}")
        actual_digest = sha256_file(temporary_layer)
        if actual_digest.lower() != digest.lower():
            temporary_layer.unlink(missing_ok=True)
            raise RuntimeError(f"镜像层 SHA256 校验失败：期望 {digest}，实际 {actual_digest}")
        logger.info("镜像层 SHA256 校验通过：%s", digest)
        if extract_caddy_from_layer(temporary_layer, CADDY_BIN):
            extracted = True
            extracted_layers.append(index)
            logger.info("第 %s 层包含 Caddy 二进制，已提取；继续检查后续镜像层。", index)
        temporary_layer.unlink(missing_ok=True)
    if not extracted or not CADDY_BIN.exists():
        raise RuntimeError("已检查全部 GHCR 镜像层，但没有找到 /usr/bin/caddy。")
    CADDY_BIN.chmod(0o755)
    logger.info("Caddy 二进制提取完成，包含 Caddy 的镜像层：%s", extracted_layers)
    modules = run_command([CADDY_BIN, "list-modules"], timeout=60, label="验证最终 Caddy 模块")
    if "anytls" not in modules.lower():
        CADDY_BIN.unlink(missing_ok=True)
        raise RuntimeError("检查完全部镜像层后，最终 Caddy 仍然没有 AnyTLS 模块。请检查镜像构建产物。")
    run_command([CADDY_BIN, "version"], timeout=20, label="检查 Caddy 版本")
    logger.info("预编译 Caddy AnyTLS 已就绪：%s", CADDY_BIN)
    return CADDY_BIN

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

def generate_caddyfile(listen_port):
    write_caddy_environment(listen_port)
    password_token = json.dumps(ensure_password(), ensure_ascii=False)
    sni_token = json.dumps(SNI, ensure_ascii=False)
    content = f'''{{
    skip_install_trust
    {log_config}
    servers :{listen_port} {{
        listener_wrappers {{
            anytls {{
                sni {sni_token}
                user default {password_token}
                log_node_info true
            }}
        }}
    }}
}}
{DOMAIN}:{listen_port} {{
    tls internal
    header -Server
    reverse_proxy {WEB_HOST}:{WEB_PORT}
}}
'''
    CADDYFILE.parent.mkdir(parents=True, exist_ok=True)
    temporary = CADDYFILE.with_suffix(CADDYFILE.suffix + ".tmp")
    temporary.write_text(content, encoding="utf-8")
    temporary.replace(CADDYFILE)
    logger.info("Caddyfile 已自动生成：%s", CADDYFILE)
    logger.info("AnyTLS 与 HTTPS 网站共用端口：%s", listen_port)
    return CADDYFILE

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
        return get_env_port(PUBLIC_SERVER_PORT, "PUBLIC_SERVER_PORT")
    return listen_port
def get_connection_info(listen_port):
    return {"server": get_server_host(), "port": get_server_port(listen_port), "password": ensure_password(), "sni": SNI, "domain": DOMAIN, "mode": ANYTLS_MODE}
def generate_mihomo_config(listen_port):
    connection = get_connection_info(listen_port)
    def yaml_quote(value):
        return json.dumps(str(value), ensure_ascii=False)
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
    MIHOMO_FILE.parent.mkdir(parents=True, exist_ok=True)
    temporary = MIHOMO_FILE.with_suffix(MIHOMO_FILE.suffix + ".tmp")
    temporary.write_text(content, encoding="utf-8")
    temporary.replace(MIHOMO_FILE)
    logger.info("Mihomo 配置已生成：%s", MIHOMO_FILE)
    if MIHOMO_SKIP_CERT_VERIFY:
        logger.warning("Mihomo skip-cert-verify=true：连接加密，但不会验证服务器证书身份。")
    return MIHOMO_FILE
def generate_configs(listen_port):
    connection = get_connection_info(listen_port)
    config = {"mode": connection["mode"], "server": connection["server"], "port": connection["port"], "password": connection["password"], "sni": connection["sni"], "domain": connection["domain"], "web_port": WEB_PORT, "mihomo_config": str(MIHOMO_FILE), "caddyfile": str(CADDYFILE), "caddy_binary": str(CADDY_BIN)}
    write_json(CONFIG_FILE, config)
    generate_mihomo_config(listen_port)
    logger.info("AnyTLS JSON 配置已生成：%s", CONFIG_FILE)
    return config
def check_caddy_binary():
    if not CADDY_BIN.exists():
        raise FileNotFoundError(f"Caddy 二进制文件不存在：{CADDY_BIN}")
    if not CADDY_BIN.is_file():
        raise RuntimeError(f"Caddy 路径不是文件：{CADDY_BIN}")
    if not os.access(CADDY_BIN, os.X_OK):
        CADDY_BIN.chmod(CADDY_BIN.stat().st_mode | 0o111)
    return CADDY_BIN
def validate_caddyfile():
    command = [check_caddy_binary(), "validate", "--config", CADDYFILE, "--adapter", "caddyfile"]
    run_command(command, env=os.environ.copy(), cwd=BASE_DIR, timeout=60, label="验证 Caddyfile")
    logger.info("Caddy 配置验证通过。")
class WebHandler(BaseHTTPRequestHandler):
    def log_message(self, format_string, *args):
        logger.info("Web: " + format_string, *args)
    def send_response_content(self, status_code, content, content_type="text/html; charset=utf-8"):
        if isinstance(content, str):
            content = content.encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(content)
    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/api/status":
            self.handle_status()
        elif path == "/api/routes":
            self.handle_routes()
        elif path in ("/py", "/py/"):
            self.handle_python_page()
        elif path == "/":
            self.handle_index()
        else:
            self.send_response_content(404, "404 Not Found", "text/plain; charset=utf-8")
    def handle_index(self):
        host = self.headers.get("Host", "localhost")
        scheme = self.headers.get("X-Forwarded-Proto", "https")
        base_url = f"{scheme}://{host}"
        routes = [
            ("HTML 首页", "/", "默认首页"),
            ("Python 服务页面", "/py", "Python Web 页面"),
            ("服务状态 API", "/api/status", "返回当前服务状态 JSON"),
            ("Web 路由列表 API", "/api/routes", "列出全部页面和接口地址")
        ]
        route_html = "".join(
            f'<li><strong>{name}</strong> — '
            f'<a href="{path}">{base_url}{path}</a><br>'
            f'<small>{description}</small></li>'
            for name, path, description in routes
        )
        html = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AnyTLS 服务首页</title>
<style>
body{{font-family:Arial,sans-serif;max-width:760px;margin:40px auto;padding:20px;line-height:1.7;color:#333}}
.card{{padding:24px;border:1px solid #ddd;border-radius:12px}}
.status{{color:green;font-weight:bold}}
li{{margin:14px 0;overflow-wrap:anywhere}}
a{{color:#1677ff;text-decoration:none}}
small{{color:#666}}
</style>
</head>
<body>
<div class="card">
<h2>AnyTLS + Web 共用端口</h2>
<p class="status">服务状态：运行中</p>
<p>当前网站与 AnyTLS 使用同一个 TCP 端口。</p>
<h3>Web 页面与 API 接口</h3>
<ul>{route_html}</ul>
<p>接口列表也可以通过 <a href="/api/routes">/api/routes</a> 获取 JSON。</p>
</div>
</body>
</html>"""
        self.send_response_content(200, html)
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
        self.send_response_content(200, html)
    def handle_status(self):
        data = {"status": "running", "service": "anytls", "web": "running", "mode": ANYTLS_MODE, "listen_port": os.getenv("LISTEN_PORT", ""), "web_port": WEB_PORT, "caddy_pid": caddy_process.pid if caddy_process else None, "timestamp": int(time.time())}
        self.send_response_content(200, json.dumps(data, ensure_ascii=False), "application/json; charset=utf-8")
    def handle_routes(self):
        host = self.headers.get("Host", "localhost")
        scheme = self.headers.get("X-Forwarded-Proto", "https")
        routes = [
            {"name": "HTML 首页", "path": "/", "url": f"{scheme}://{host}/", "type": "html"},
            {"name": "Python 服务页面", "path": "/py", "url": f"{scheme}://{host}/py", "type": "html"},
            {"name": "服务状态 API", "path": "/api/status", "url": f"{scheme}://{host}/api/status", "type": "json"},
            {"name": "Web 路由列表 API", "path": "/api/routes", "url": f"{scheme}://{host}/api/routes", "type": "json"}
        ]
        data = {
            "service": "anytls-web",
            "default_page": "/",
            "routes": routes
        }
        self.send_response_content(200, json.dumps(data, ensure_ascii=False, indent=2), "application/json; charset=utf-8")
    def do_HEAD(self):
        path = urlparse(self.path).path
        if path in ("/", "/py", "/py/", "/api/status", "/api/routes"):
            self.send_response(200)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

def start_web_server():
    global web_server, web_thread
    if web_server is not None:
        return web_server
    if check_local_port(WEB_PORT, WEB_HOST):
        raise RuntimeError(f"Python Web 端口 {WEB_HOST}:{WEB_PORT} 已被占用。")
    web_server = ThreadingHTTPServer((WEB_HOST, WEB_PORT), WebHandler)
    web_server.daemon_threads = True
    web_thread = threading.Thread(target=web_server.serve_forever, name="python-web-server", daemon=True)
    web_thread.start()
    logger.info("Python Web 服务已启动：%s:%s", WEB_HOST, WEB_PORT)
    return web_server
def stop_web_server():
    global web_server, web_thread
    if web_server is not None:
        try:
            web_server.shutdown()
            web_server.server_close()
        except Exception as exc:
            logger.warning("停止 Python Web 服务异常：%s", exc)
        web_server = None
    if web_thread is not None and web_thread.is_alive():
        web_thread.join(timeout=5)
    web_thread = None
    logger.info("Python Web 服务已停止。")
def start_caddy():
    global caddy_process
    caddy_bin = check_caddy_binary()
    command = [str(caddy_bin), "run", "--config", str(CADDYFILE), "--adapter", "caddyfile"]
    env = os.environ.copy()
    env["XDG_DATA_HOME"] = str(CADDY_DATA_DIR)
    env["XDG_CONFIG_HOME"] = str(CADDY_CONFIG_DIR)
    try:
        caddy_process = subprocess.Popen(command, cwd=str(BASE_DIR), env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
    except OSError as exc:
        raise RuntimeError(f"Caddy 启动失败：{exc}") from exc
    logger.info("Caddy 已启动，PID：%s", caddy_process.pid)
    return caddy_process
def monitor_caddy_output(process):
    if process.stdout is None:
        return
    try:
        for line in process.stdout:
            line = line.rstrip()
            if line:
                logger.info("[Caddy] %s", line)
            if shutdown_event.is_set():
                break
    except Exception as exc:
        logger.warning("读取 Caddy 日志异常：%s", exc)
def stop_caddy():
    global caddy_process
    if caddy_process is None:
        return
    if caddy_process.poll() is None:
        logger.info("正在停止 Caddy...")
        try:
            caddy_process.terminate()
            caddy_process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            logger.warning("Caddy 未及时退出，尝试强制结束。")
            caddy_process.kill()
            caddy_process.wait(timeout=5)
        except Exception as exc:
            logger.warning("停止 Caddy 时发生异常：%s", exc)
    caddy_process = None
    logger.info("Caddy 已停止。")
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
        logger.error("Caddy 进程退出，退出码：%s", return_code)
        logger.info("%s 秒后尝试重新启动 Caddy。", restart_delay)
        if shutdown_event.wait(restart_delay):
            break
        try:
            process = start_caddy()
            threading.Thread(target=monitor_caddy_output, args=(process,), name="caddy-log-monitor", daemon=True).start()
            restart_delay = 3
        except Exception as exc:
            logger.error("Caddy 重启失败：%s", exc)
            restart_delay = min(restart_delay * 2, max_restart_delay)
def stop_all(signum=None, frame=None):
    if shutdown_event.is_set():
        return
    logger.info("收到退出信号，正在关闭服务...")
    shutdown_event.set()
    stop_web_server()
    stop_caddy()
    logger.info("服务已全部停止。")
def register_signals():
    signal.signal(signal.SIGTERM, stop_all)
    signal.signal(signal.SIGINT, stop_all)
def main():
    global caddy_process
    try:
        logger.info("======================================")
        logger.info("单文件 AnyTLS 服务启动中...")
        logger.info("项目目录：%s", BASE_DIR)
        logger.info("数据目录：%s", DATA_DIR)
        logger.info("======================================")
        register_signals()
        listen_port = get_listen_port()
        ensure_password()
        ensure_host_config()
        if listen_port == WEB_PORT:
            raise RuntimeError("AnyTLS 外部监听端口与 Python Web 内部端口相同，请调整 WEB_PORT。")
        if check_local_port(WEB_PORT, WEB_HOST):
            raise RuntimeError(f"Python Web 端口 {WEB_HOST}:{WEB_PORT} 已被占用。")
        logger.info("正在获取预编译 Caddy AnyTLS，不会下载 Go 或执行源码编译。")
        download_prebuilt_caddy()
        generate_caddyfile(listen_port)
        generate_configs(listen_port)
        validate_caddyfile()
        start_web_server()
        process = start_caddy()
        threading.Thread(target=monitor_caddy_output, args=(process,), name="caddy-log-monitor", daemon=True).start()
        logger.info("======================================")
        logger.info("AnyTLS 服务启动完成。")
        logger.info("外部监听地址：%s:%s", LISTEN_HOST, listen_port)
        logger.info("Python Web 地址：%s:%s", WEB_HOST, WEB_PORT)
        logger.info("Web 首页：/")
        logger.info("Python 页面：/py")
        logger.info("状态接口：/api/status")
        logger.info("Caddyfile：%s", CADDYFILE)
        logger.info("Mihomo 配置：%s", MIHOMO_FILE)
        logger.info("JSON 配置：%s", CONFIG_FILE)
        logger.info("======================================")
        logger.info("========== mihomo.yaml 配置开始 ==========")
        print(MIHOMO_FILE.read_text(encoding="utf-8"), flush=True)
        logger.info("========== mihomo.yaml 配置结束 ==========")
        supervise_caddy()
    except KeyboardInterrupt:
        logger.info("收到键盘中断。")
    except Exception as exc:
        logger.exception("程序启动或运行失败：%s", exc)
        raise
    finally:
        stop_all()
if __name__ == "__main__":
    main()
