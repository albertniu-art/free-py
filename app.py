#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Linux Python 3.11+ | python3 app.py 或 python3 main.py
PORT=平台 TCP 端口，PW=节点和管理页面共用密码（至少 8 个字符），APP_PATH=运行目录。
首页右下角 ··· → /links，使用 admin 和 PW 登录。仅通过可信 HTTPS 登录。
GET /api/mihomo.json 支持 Authorization: Bearer <PW>。
"""
import base64
import os
import sys
import json
import secrets
import time
import socket
import selectors
import ipaddress
import re
import tempfile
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
# v2.0版本支持http页面与 ANYTLS 协议
# ============================================================
# ============================================================
# 0. 用户配置区：所有需要修改的参数集中在这里
# ============================================================
# ---------- 密码配置 ----------
# 启用 AnyTLS 时，留空会生成本次运行的随机密码。
PASSWORD = ""
# ---------- 部署模式 ----------
# wispbyte：面板主端口同时接收 HTTP 网页回源、HTTPS 和 AnyTLS。
# direct：Caddy 在同一个公网 TCP 端口提供 HTTPS 网页和 AnyTLS。
DEPLOYMENT = os.getenv("DEPLOYMENT", "wispbyte").strip().lower()
# ---------- 连接模式 ----------
# ip：使用公网 IP，domain：使用可直连的 DNS 域名。
ANYTLS_MODE = "ip"
# ---------- 域名 + SNI 模式 ----------
# domain：域名 + SNI 模式
DOMAIN = ""
# SNI 必须是 DNS 名称。IP 模式通过 IP 拨号，默认用 DOMAIN 或 docs.microsoft.com 作为 SNI。
SNI = "docs.microsoft.com"
# ---------- 服务器端口+公网端口 ----------
# PORT 为 Wispbyte 主分配端口。PUBLIC_SERVER_PORT 为 AnyTLS 的公网 TCP 端口。
PORT = ""
PUBLIC_SERVER_PORT = ""
# ---------- caddy日志级别 ----------
# DEBUG、INFO、WARN、ERROR ，可以设置默认INFO
CADDY_LOG_LEVEL = "ERROR"
# ============================================================
ANYTLS_MODE = os.getenv("ANYTLS_MODE", ANYTLS_MODE).strip().lower()
SERVER_HOST = os.getenv("SERVER_HOST", "").strip()
PUBLIC_SERVER_HOST = os.getenv("PUBLIC_SERVER_HOST", "").strip()
PUBLIC_SERVER_PORT = os.getenv("PUBLIC_SERVER_PORT", PUBLIC_SERVER_PORT).strip()
ANYTLS_PORT = os.getenv("ANYTLS_PORT", "").strip()
SERVER_PORT = os.getenv("SERVER_PORT", "").strip()
PLATFORM_PORT = os.getenv("PORT", PORT).strip()
LISTEN_HOST = os.getenv("LISTEN_HOST", "0.0.0.0").strip()
WEB_HOST = os.getenv("WEB_HOST", "127.0.0.1").strip()
WEB_PORT = int(os.getenv("WEB_PORT", "8080"))
WEB_ORIGIN_SCHEME = os.getenv("WEB_ORIGIN_SCHEME", "http").strip().lower()
TLS_MODE = os.getenv("TLS_MODE", "auto").strip().lower()
WEB_ORIGIN_CERT = os.getenv("WEB_ORIGIN_CERT", "").strip()
WEB_ORIGIN_KEY = os.getenv("WEB_ORIGIN_KEY", "").strip()
DOMAIN = os.getenv("DOMAIN", DOMAIN).strip()
SNI = (os.getenv("SNI") or os.getenv("ANYTLS_SNI") or SNI).strip()
# Both the node and the management endpoints use one effective password.
PASSWORD = next((os.getenv(key, "").strip() for key in ("PW", "ANYTLS_PASSWORD", "PASSWORD")
                 if os.getenv(key, "").strip()), PASSWORD.strip())
MIHOMO_SKIP_CERT_VERIFY = os.getenv("MIHOMO_SKIP_CERT_VERIFY", "true").strip().lower() in ("1", "true", "yes", "on")
PRINT_MIHOMO_CONFIG = os.getenv("PRINT_MIHOMO_CONFIG", "false").strip().lower() in ("1", "true", "yes", "on")
CADDY_IMAGE = os.getenv("CADDY_IMAGE", "ghcr.io/evaneonf/caddy-anytls").strip()
CADDY_IMAGE_TAG = os.getenv("CADDY_IMAGE_TAG", "latest").strip()
BASE_DIR = Path(os.getenv("APP_PATH") or tempfile.gettempdir()).expanduser().resolve()
DATA_DIR = Path(os.getenv("DATA_DIR", str(BASE_DIR / f"anytls-{os.getuid()}"))).expanduser()
CERT_DIR = Path(os.getenv("CERT_DIR", str(DATA_DIR / "certs"))).expanduser()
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
DATA_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
if DATA_DIR.stat().st_uid != os.getuid() or DATA_DIR.stat().st_mode & 0o022:
    raise RuntimeError("请指定自己拥有且其他用户不可写的 DATA_DIR")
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
    for value, name in ((PLATFORM_PORT, "PORT"), (ANYTLS_PORT, "ANYTLS_PORT"), (SERVER_PORT, "SERVER_PORT")):
        port = get_env_port(value, name)
        if port is not None:
            logger.info("Caddy 共享监听端口：%s（来源：%s）", port, name)
            return port
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind((LISTEN_HOST, 0))
            port = sock.getsockname()[1]
        logger.warning("未检测到环境变量端口，自动分配空闲端口：%s", port)
        logger.warning("自动分配的端口不一定被云平台映射到公网。")
        return port
    except OSError as exc:
        raise RuntimeError(f"自动获取空闲端口失败：{exc}") from exc


def ensure_password():
    global PASSWORD
    if not PASSWORD:
        PASSWORD = secrets.token_urlsafe(24)
        logger.info("已为本次运行生成随机 AnyTLS 密码。")
    if len(PASSWORD) < 8:
        raise ValueError("AnyTLS 密码至少需要 8 个字符。")
    return PASSWORD


def is_ip_address(host):
    try:
        return bool(ipaddress.ip_address(host))
    except ValueError:
        return False


def ensure_host_config():
    global PUBLIC_SERVER_HOST, SNI
    if ANYTLS_MODE not in ("ip", "domain"):
        raise ValueError("ANYTLS_MODE 仅支持 ip 或 domain。")
    if TLS_MODE not in ("auto", "internal"):
        raise ValueError("TLS_MODE 仅支持 auto 或 internal。")
    if WEB_ORIGIN_SCHEME not in ("http", "https"):
        raise ValueError("WEB_ORIGIN_SCHEME 仅支持 http 或 https。")
    if bool(WEB_ORIGIN_CERT) != bool(WEB_ORIGIN_KEY):
        raise ValueError("WEB_ORIGIN_CERT 与 WEB_ORIGIN_KEY 必须一起设置。")
    host = PUBLIC_SERVER_HOST or SERVER_HOST
    if ANYTLS_MODE == "ip":
        if not host:
            host = DOMAIN if is_ip_address(DOMAIN) else get_public_ip()
        if not is_ip_address(host):
            raise ValueError("IP 模式请将 PUBLIC_SERVER_HOST 设为节点公网 IP。")
        if not SNI or is_ip_address(SNI):
            SNI = DOMAIN if DOMAIN and not is_ip_address(DOMAIN) else "anytls.local"
    else:
        if not DOMAIN or is_ip_address(DOMAIN):
            raise ValueError("域名模式请将 DOMAIN 设为节点域名。")
        host = host or DOMAIN
        SNI = SNI or DOMAIN
    if any(not is_ip_address(name) and not re.fullmatch(r"[A-Za-z0-9.-]+", name)
           for name in (host, SNI, DOMAIN) if name):
        raise ValueError("节点地址、DOMAIN 和 SNI 只能填写主机名或 IP，不能包含协议或端口。")
    label = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    if len(SNI) > 253 or is_ip_address(SNI) or not re.fullmatch(rf"{label}(?:\.{label})*", SNI):
        raise ValueError("AnyTLS 模块的 SNI 必须是具体的 DNS 名称。")
    PUBLIC_SERVER_HOST = host


def host_port(host, port):
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def write_private_text(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    output = tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=path.parent, delete=False
    )
    temporary = Path(output.name)
    try:
        with output:
            output.write(content)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def write_json(path, data):
    write_private_text(path, json.dumps(data, ensure_ascii=False, indent=2) + "\n")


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
    data = json.loads(http_request(f"https://ghcr.io/token?{query}", timeout=30).decode("utf-8"))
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
        selected = next((item for item in manifest["manifests"] if item.get("platform", {}).get("os") == "linux" and item.get("platform", {}).get("architecture") == arch), None)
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
            if normalized not in ("usr/bin/caddy", "bin/caddy") or not member.isfile():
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
        raise RuntimeError("最终 Caddy 没有 AnyTLS 模块，请检查镜像构建产物。")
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
    caddy_host, caddy_port = LISTEN_HOST, listen_port
    if DEPLOYMENT == "wispbyte":
        caddy_host, caddy_port = "127.0.0.1", web_server.tls_port
    backend_host = "127.0.0.1" if WEB_HOST == "0.0.0.0" else WEB_HOST
    primary = PUBLIC_SERVER_HOST if ANYTLS_MODE == "ip" else DOMAIN
    hosts = dict.fromkeys((primary, SNI))
    if DEPLOYMENT == "wispbyte" and WEB_ORIGIN_SCHEME == "https" and DOMAIN:
        hosts[DOMAIN] = None
    content = f'''{{
    admin off
    auto_https disable_redirects
    skip_install_trust
    default_sni {primary}
{log_config}
    servers {host_port(caddy_host, caddy_port)} {{
        protocols h1 h2
        listener_wrappers {{
            anytls {{
                sni {SNI}
                user default {password_token}
            }}
        }}
    }}
}}
'''
    for host in hosts:
        tls = ""
        cert_host = DOMAIN if DOMAIN in hosts else SNI
        if WEB_ORIGIN_CERT and host == cert_host:
            cert = json.dumps(str(resolve_path(Path(WEB_ORIGIN_CERT).expanduser())))
            key = json.dumps(str(resolve_path(Path(WEB_ORIGIN_KEY).expanduser())))
            tls = f"    tls {cert} {key}\n"
        elif ANYTLS_MODE == "ip" or TLS_MODE == "internal" or DEPLOYMENT == "wispbyte":
            tls = "    tls internal\n"
        content += f'''https://{host_port(host, caddy_port)} {{
    bind {caddy_host}
{tls}    header -Server
    reverse_proxy {host_port(backend_host, WEB_PORT)}
}}
'''
    write_private_text(CADDYFILE, content)
    logger.info("Caddyfile 已生成：%s", CADDYFILE)
    return CADDYFILE


def get_server_host():
    return PUBLIC_SERVER_HOST or SERVER_HOST or DOMAIN


def get_server_port(listen_port):
    if PUBLIC_SERVER_PORT:
        return get_env_port(PUBLIC_SERVER_PORT, "PUBLIC_SERVER_PORT")
    return listen_port


def get_connection_info(listen_port):
    return {"server": get_server_host(), "port": get_server_port(listen_port), "password": ensure_password(), "sni": SNI, "domain": DOMAIN, "mode": ANYTLS_MODE}
runtime_yaml = ""


def mihomo_node(listen_port):
    info = get_connection_info(listen_port)
    return {"name": "AnyTLS-Server", "type": "anytls", "server": info["server"],
            "port": info["port"], "password": info["password"], "sni": info["sni"],
            "skip-cert-verify": MIHOMO_SKIP_CERT_VERIFY}


def generate_mihomo_config(listen_port):
    global runtime_yaml
    connection = mihomo_node(listen_port)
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
    runtime_yaml = content
    write_private_text(MIHOMO_FILE, content)
    logger.info("Mihomo 配置已生成：%s", MIHOMO_FILE)
    if MIHOMO_SKIP_CERT_VERIFY:
        logger.warning("Mihomo skip-cert-verify=true：连接加密，但不会验证服务器证书身份。")
    return MIHOMO_FILE


def generate_configs(listen_port):
    connection = get_connection_info(listen_port)
    config = {"mode": connection["mode"], "server": connection["server"], "port": connection["port"], "password": connection["password"], "sni": connection["sni"], "domain": connection["domain"], "web_port": WEB_PORT, "listen_port": listen_port, "mihomo_config": str(MIHOMO_FILE), "caddyfile": str(CADDYFILE), "caddy_binary": str(CADDY_BIN)}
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
ROUTES = {
    "/": ("Daybreak Journal", "html"),
    "/links": ("服务入口", "html"),
    "/api/status": ("运行状态", "json"),
    "/api/routes": ("接口列表", "json"),
    "/api/mihomo": ("配置下载信息", "json"),
    "/api/mihomo.json": ("Mihomo 节点参数", "json"),
    "/mihomo.yaml": ("下载 Mihomo 配置", "yaml"),
    "/docs": ("接口说明", "html"),
}

PANEL = """<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>服务入口 · Daybreak</title>
<style>
body{max-width:42rem;margin:8vh auto;padding:0 5%;background:#fff9f0;color:#482720;font:16px/1.7 system-ui}
a{color:#752b25}li{padding:1rem 0;border-bottom:1px solid #dfc3ad;display:flex;flex-wrap:wrap;justify-content:space-between;gap:.6rem}
ul{padding:0}button{color:inherit;background:#ffebcf;border:0;border-radius:.4rem;padding:.4rem .9rem;cursor:pointer}
code{font-size:.9rem}p{font-size:.9rem}
</style><a href="/">← Daybreak</a><h1>服务入口</h1>
<p>所有接口使用 GET。复制的链接不含凭据，访问时需使用 HTTP Basic 登录或发送 Authorization: Bearer &lt;PW&gt;。请通过可信 HTTPS 访问。</p>
<ul>""" + "".join(
    f'<li><a href="{path}">{name} <code>{path}</code></a><button>复制链接</button></li>'
    for path, (name, kind) in ROUTES.items() if kind != "html"
) + """</ul><p>节点 JSON 直接取自运行内存，端口为对外连接端口。JSON 和 YAML 都包含节点密码，请妥善保管。</p>
<script>
for(const b of document.querySelectorAll('button')) b.onclick=async()=>{
 const url=b.previousElementSibling.href;
 try{await navigator.clipboard.writeText(url); b.textContent='已复制';setTimeout(()=>b.textContent='复制链接',1500)}
 catch{prompt('复制链接',url)}
}
</script></html>"""


class WebRoutes:
    def respond_json(self, data, status=200):
        self.send_response_content(status, json.dumps(data, ensure_ascii=False, indent=2),
                                   "application/json; charset=utf-8")

    def authorized(self):
        scheme, _, value = self.headers.get("Authorization", "").partition(" ")
        if len(PASSWORD) < 8:
            return False
        if scheme.lower() == "basic":
            expected = base64.b64encode(("admin:" + PASSWORD).encode())
        elif scheme.lower() == "bearer":
            expected = PASSWORD.encode()
        else:
            return False
        return secrets.compare_digest(value.encode(), expected)

    def do_GET(self):
        path = urlparse(self.path).path
        if path in ("/", "/py", "/py/"):
            return self.handle_index()
        if path not in ROUTES:
            return self.respond_json({"error": "not_found"}, 404)
        if not self.authorized():
            return self.respond_json({"error": "unauthorized"}, 401)
        if path in ("/links", "/docs"):
            return self.send_response_content(200, PANEL)
        if path == "/api/routes":
            return self.respond_json({"service": "anytls-web", "default_page": "/",
                "routes": [{"name": name, "path": p, "type": kind}
                           for p, (name, kind) in ROUTES.items()]})
        proc = caddy_process
        running = proc is not None and proc.poll() is None
        if path == "/api/status":
            return self.respond_json(dict(status="running" if running else ("starting" if web_server else "web_only"),
                service="anytls-web", web="running", mode=ANYTLS_MODE, deployment=DEPLOYMENT if web_server else "asgi",
                listen_port=os.getenv("LISTEN_PORT"), web_port=WEB_PORT if web_server else PLATFORM_PORT,
                caddy_pid=proc.pid if running else None, timestamp=int(time.time())))
        if not running and web_server is None:
            return self.respond_json({"status": "web_only", "detail": "Start python3 app.py with raw TCP for AnyTLS"}, 503)
        if not running:
            return self.respond_json({"status": "not_ready"}, 503)
        if path == "/api/mihomo.json":
            return self.respond_json(mihomo_node(int(os.environ["LISTEN_PORT"])))
        if path == "/api/mihomo":
            return self.respond_json({"status": "ready", "download_path": "/mihomo.yaml",
                                      "json_path": "/api/mihomo.json", "file": str(MIHOMO_FILE)})
        if path == "/mihomo.yaml":
            return self.send_response_content(200, runtime_yaml, "application/yaml; charset=utf-8")

    do_HEAD = do_GET

    def handle_index(self):
        self.send_response_content(200, """<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Daybreak Journal</title>
<style>
*{box-sizing:border-box}
body{max-width:60rem;margin:auto;padding:0 clamp(1rem,4vw,3rem);background:#fff9f0;color:#482720;font:16px/1.7 system-ui,sans-serif}
header,nav,footer{display:flex;flex-wrap:wrap;align-items:center;gap:1.25rem}
header{justify-content:space-between;padding:1.25rem 0}
header strong,h1,h2,h3{font-family:Georgia,serif;font-weight:500}
header strong{font-size:1.4rem;color:#8c3126}
nav,footer{font-size:.85rem}
a{color:inherit;text-underline-offset:.25em}
a:hover{color:#a7402d}
.hero{padding:clamp(2.25rem,7vw,5rem) clamp(1.25rem,6vw,4rem);border-radius:.4rem;background:radial-gradient(circle at 87% 38%,#f4b34f 0 2.7rem,transparent 2.75rem),linear-gradient(115deg,#ffebcf,#f8c8b0)}
h1{max-width:9ch;margin:0;color:#752b25;font-size:clamp(3rem,8vw,5.7rem);line-height:.98;letter-spacing:-.045em}
h2{margin:0 0 .75rem;font-size:1.8rem}
h3{margin:0;font-size:1.35rem}
p{max-width:56ch;margin:.5rem 0 0}
.hero p{max-width:25ch}
section{padding:1.8rem 0 0}
article,footer{border-top:1px solid #dfc3ad}
article{padding:.9rem 0}
footer{margin-top:1.8rem;padding:1rem 0 1.5rem}
@media(max-width:32rem){.hero{background:linear-gradient(115deg,#ffebcf,#f8c8b0)}}
</style>
<header><strong>Daybreak</strong><nav aria-label="Main"><a href="#journal">Journal</a><a href="#about">About</a></nav></header>
<main>
<div class="hero"><h1>A quieter start.</h1><p>A personal journal on mornings, making things, and beginning again.</p></div>
<section id="journal"><h2>Journal</h2>
<article><h3>Before the city wakes</h3><p>I take the same walk most mornings. The bakery lights come on first, then the buses start to run. For a few minutes, there is nothing to do but notice.</p></article>
<article><h3>One good page</h3><p>When a project feels too big, I write one page by hand. A few clear sentences are usually enough to see where I want to go next.</p></article>
</section>
<section id="about"><h2>About</h2><p>I write here about the small routines that make room for creative work and the things I notice along the way.</p></section>
</main>
<footer>© Daybreak Journal <a href="/links" style="margin-left:auto;padding:.5rem" aria-label="Service links" title="Service links">···</a></footer></html>""")


class WebHandler(WebRoutes, BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send_response_content(self, status_code, content, content_type="text/html; charset=utf-8"):
        if isinstance(content, str):
            content = content.encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        if status_code == 401:
            self.send_header("WWW-Authenticate", 'Basic realm="Daybreak", charset="UTF-8"')
        if content_type.startswith("application/yaml"):
            self.send_header("Content-Disposition", 'attachment; filename="mihomo.yaml"')
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(content)



# Hosted ASGI mode serves HTTP only. The standalone entry owns the raw TCP listener.
def ensure_fastapi():
    """Only ASGI needs FastAPI. Keep fallback dependencies outside system Python."""
    import importlib.util
    if importlib.util.find_spec("fastapi") is not None:
        return
    cache = DATA_DIR / ("fastapi-0.168.3-" + sys.implementation.cache_tag + "-" + platform.machine())
    if not (cache / "fastapi" / "__init__.py").is_file():
        if os.getenv("AUTO_INSTALL", "1").lower() in ("0", "false", "off", "no"):
            raise RuntimeError("请先运行 python3 -m pip install -r requirements.txt")
        logger.info("未找到 FastAPI，正在安装至 %s", cache)
        with tempfile.TemporaryDirectory(dir=DATA_DIR) as scratch:
            target = Path(scratch) / "packages"
            try:
                subprocess.run([sys.executable, "-m", "pip", "install", "--disable-pip-version-check",
                                "--only-binary=:all:", "--target", str(target), "fastapi==0.168.3"],
                               check=True, timeout=240)
            except (OSError, subprocess.SubprocessError) as exc:
                raise RuntimeError("FastAPI 自动安装失败，请在构建阶段安装 requirements.txt") from exc
            try:
                target.rename(cache)
            except OSError:
                if not (cache / "fastapi" / "__init__.py").is_file():
                    raise
    sys.path.insert(0, str(cache))
    importlib.invalidate_caches()


if __name__ != "__main__":
    ensure_fastapi()
    from fastapi import FastAPI, Request, Response

    app = FastAPI()
    # FastAPI registers /docs first. Give the shared routes priority below.



    class HostedRoutes(WebRoutes):
        def __init__(self, request):
            self.headers = request.headers
            self.command = request.method
            self.path = request.url.path

        def send_response_content(self, status_code, content, content_type="text/html; charset=utf-8"):
            headers = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
                       "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff",
                       "Content-Type": content_type}
            if status_code == 401:
                headers["WWW-Authenticate"] = 'Basic realm="Daybreak", charset="UTF-8"'
            self.response = Response(content, status_code=status_code, headers=headers)
            if self.command == "HEAD":
                self.response.body = b""


    @app.api_route("/{path:path}", methods=["GET", "HEAD"], include_in_schema=False)
    async def hosted_web(request: Request):
        handler = HostedRoutes(request)
        handler.do_GET()
        return handler.response


    app.router.routes.insert(0, app.router.routes.pop())


class SharedWebServer(ThreadingHTTPServer):
    def __init__(self, address):
        self.connections = threading.BoundedSemaphore(256)
        super().__init__(address, WebHandler)
        try:
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                self.tls_port = sock.getsockname()[1]
        except OSError:
            self.server_close()
            raise
    def process_request(self, request, client_address):
        if not self.connections.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.connections.release()
            raise
    def process_request_thread(self, request, client_address):
        try:
            request.settimeout(10)
            first_byte = request.recv(1, socket.MSG_PEEK)
            if first_byte == b"\x16":
                self.relay_tls(request)
            elif first_byte:
                super().process_request_thread(request, client_address)
        except OSError as exc:
            logger.debug("共享端口连接结束：%s", exc)
        finally:
            request.close()
            self.connections.release()
    def relay_tls(self, client):
        with socket.create_connection(("127.0.0.1", self.tls_port), timeout=5) as upstream, \
                selectors.DefaultSelector() as selector:
            client.settimeout(30)
            upstream.settimeout(30)
            selector.register(client, selectors.EVENT_READ, upstream)
            selector.register(upstream, selectors.EVENT_READ, client)
            while selector.get_map() and not shutdown_event.is_set():
                for event, _ in selector.select(timeout=1):
                    source, target = event.fileobj, event.data
                    data = source.recv(65536)
                    if data:
                        target.sendall(data)
                    else:
                        selector.unregister(source)
                        try:
                            target.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass


def start_web_server():
    global WEB_PORT, web_server, web_thread
    if web_server is not None:
        return web_server
    address = (WEB_HOST, WEB_PORT)
    if DEPLOYMENT == "wispbyte":
        web_server = SharedWebServer(address)
    else:
        web_server = ThreadingHTTPServer(address, WebHandler)
    WEB_PORT = web_server.server_port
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
    global WEB_HOST, WEB_PORT
    try:
        register_signals()
        if DEPLOYMENT not in ("wispbyte", "direct"):
            raise ValueError("DEPLOYMENT 仅支持 wispbyte 或 direct。")
        listen_port = get_listen_port()
        ensure_password()
        ensure_host_config()
        if DEPLOYMENT == "wispbyte":
            WEB_HOST, WEB_PORT = LISTEN_HOST, listen_port
        elif listen_port == WEB_PORT:
            raise ValueError("WEB_PORT 是 Python 的内部端口，请与共享公网监听端口使用不同的值。")
        download_prebuilt_caddy()
        start_web_server()
        generate_caddyfile(listen_port)
        validate_caddyfile()
        generate_configs(listen_port)
        if not shutdown_event.is_set():
            process = start_caddy()
            threading.Thread(
                target=monitor_caddy_output, args=(process,), name="caddy-log-monitor", daemon=True
            ).start()
            public_port = get_server_port(listen_port)
            endpoint = host_port(get_server_host(), public_port)
            logger.info("AnyTLS 和 HTTPS 网页共用入口：%s", endpoint)
            primary = get_server_host() if ANYTLS_MODE == "ip" else DOMAIN
            logger.info("直连首页：https://%s/", host_port(primary, public_port))
            if DEPLOYMENT == "wispbyte" and DOMAIN and not is_ip_address(DOMAIN):
                logger.info("平台域名首页：https://%s/", DOMAIN)
            if PRINT_MIHOMO_CONFIG:
                logger.info("========== mihomo.yaml 配置开始 ==========")
                print(MIHOMO_FILE.read_text(encoding="utf-8"), end="", flush=True)
                logger.info("========== mihomo.yaml 配置结束 ==========")
            supervise_caddy()
    except Exception as exc:
        logger.exception("程序启动或运行失败：%s", exc)
        raise
    finally:
        stop_all()


if __name__ == "__main__":
    main()
