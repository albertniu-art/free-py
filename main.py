#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Linux Python 3.11+ | python3 main.py 或 uvicorn main:app --workers 1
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
# Explicit file paths win. APP_PATH is the actual root, not its parent.
_root = next((os.environ[key].strip() for key in
              ("APP_PATH", "APP-PATH", "app-path", "BASE_PATH", "BASEPATH", "BASE_DIR")
              if os.environ.get(key, "").strip()), "")
_data = os.getenv("DATA_DIR", "").strip()
_default_root = Path(tempfile.gettempdir()) / f"anytls-{os.getuid()}"
BASE_DIR = Path(_root or _data or _default_root).expanduser().resolve()
BASE_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)


def resolve_path(path):
    """Resolve explicit relative paths against APP_PATH, as in the original scripts."""
    return (BASE_DIR / Path(path).expanduser()).resolve()


def default_path(parent, relative):
    target = parent / relative
    if not target.resolve().is_relative_to(parent):
        raise ValueError(f"默认路径 {target} 超出 {parent}，请检查符号链接")
    # A sticky shared root such as /tmp must not supply another user's files.
    if parent.stat().st_mode & 0o022:
        if not parent.stat().st_mode & 0o1000:
            raise RuntimeError("请使用私有目录或带 sticky 位的临时目录")
        first = parent / Path(relative).parts[0]
        if first.is_symlink() or (first.exists() and
                (first.stat().st_uid != os.getuid() or first.stat().st_mode & 0o022)):
            raise RuntimeError(f"请使用私有 APP_PATH，路径不安全：{first}")
        if Path(relative).parent != Path("."):
            first.mkdir(mode=0o700, exist_ok=True)
    return target.resolve()


DATA_DIR = resolve_path(_data) if _root and _data else BASE_DIR
DATA_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)


def output_path(key, default):
    value = os.getenv(key, "").strip()
    return resolve_path(value) if value else default_path(BASE_DIR, default)


CERT_DIR = output_path("CERT_DIR", "certs")
CADDYFILE = output_path("CADDYFILE", "Caddyfile")
CONFIG_FILE = output_path("CONFIG_FILE", "config.json")
MIHOMO_FILE = output_path("MIHOMO_FILE", "mihomo.yaml")
LOG_FILE = output_path("LOG_FILE", "app.log")
CADDY_DATA_DIR = output_path("CADDY_DATA_DIR", "caddy")
CADDY_CONFIG_DIR = output_path("CADDY_CONFIG_DIR", "caddy-config")
TEMP_DIR = output_path("TEMP_DIR", "tmp")
CACHE_DIR = output_path("CACHE_DIR", "cache")
CADDY_BIN = output_path("CADDY_BIN", ".local/bin/caddy")
EXTERNAL_CADDY = not CADDY_BIN.is_relative_to(BASE_DIR)
for directory in (CERT_DIR, CADDYFILE.parent, CONFIG_FILE.parent, MIHOMO_FILE.parent,
                  LOG_FILE.parent, CADDY_DATA_DIR, CADDY_CONFIG_DIR, TEMP_DIR, CACHE_DIR):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
if not CADDY_BIN.exists():
    CADDY_BIN.parent.mkdir(mode=0o700, parents=True, exist_ok=True)


def child_env(env=None):
    result = (os.environ if env is None else env).copy()
    result.update(TMPDIR=str(TEMP_DIR), TEMP=str(TEMP_DIR), TMP=str(TEMP_DIR),
                  XDG_CACHE_HOME=str(CACHE_DIR), PIP_CACHE_DIR=str(CACHE_DIR / "pip"),
                  XDG_DATA_HOME=str(CADDY_DATA_DIR), XDG_CONFIG_HOME=str(CADDY_CONFIG_DIR),
                  PYTHONPYCACHEPREFIX=str(CACHE_DIR / "pycache"))
    return result


if CADDY_LOG_LEVEL == "DEBUG":
    log_config = "    debug\n"
else:
    log_config = f'''    log {{
        level {CADDY_LOG_LEVEL}
        output stderr
    }}
'''


logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO").upper(), format="%(asctime)s [%(levelname)s] %(message)s", handlers=[logging.StreamHandler(sys.stdout), logging.FileHandler(LOG_FILE, encoding="utf-8")])
logger = logging.getLogger("anytls-app")
logger.info("运行根目录 %s，数据目录 %s，Caddy %s", BASE_DIR, DATA_DIR, CADDY_BIN)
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
        result = subprocess.run(command, cwd=str(cwd or DATA_DIR), env=child_env(env), text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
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
    if CADDY_BIN.exists():
        if not os.access(CADDY_BIN, os.X_OK):
            raise PermissionError(13, "Caddy 文件没有执行权限", str(CADDY_BIN))
        try:
            modules = run_command([CADDY_BIN, "list-modules"], timeout=30, label="检查现有 Caddy 模块")
            if "anytls" in modules.lower():
                logger.info("已找到可用的预编译 Caddy AnyTLS。")
                return CADDY_BIN
            if os.getenv("CADDY_BIN", "").strip():
                raise RuntimeError("指定的 CADDY_BIN 缺少 AnyTLS 模块")
            logger.warning("现有 Caddy 不包含 AnyTLS 模块，将重新下载。")
        except PermissionError:
            raise
        except Exception as exc:
            if os.getenv("CADDY_BIN", "").strip():
                raise
            logger.warning("现有 Caddy 检查失败，将重新下载：%s", exc)
    repository = CADDY_IMAGE.removeprefix("ghcr.io/").strip("/")
    if "/" not in repository:
        raise ValueError("CADDY_IMAGE 必须是 ghcr.io 下的完整镜像路径。")
    arch = detect_image_arch()
    logger.info("准备下载预编译 Caddy AnyTLS：%s:%s（linux/%s）", repository, CADDY_IMAGE_TAG, arch)
    token = get_registry_token(repository)
    manifest = get_image_manifest(repository, CADDY_IMAGE_TAG, token, arch)
    headers = {"Authorization": f"Bearer {token}"}
    temporary_layer = TEMP_DIR / "caddy-image-layer.tmp"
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
        if EXTERNAL_CADDY:
            raise PermissionError(13, "外部 Caddy 不可执行", str(CADDY_BIN))
        CADDY_BIN.chmod(CADDY_BIN.stat().st_mode | 0o111)
    return CADDY_BIN


def validate_caddyfile():
    command = [check_caddy_binary(), "validate", "--config", CADDYFILE, "--adapter", "caddyfile"]
    run_command(command, env=os.environ.copy(), cwd=DATA_DIR, timeout=60, label="验证 Caddyfile")
    logger.info("Caddy 配置验证通过。")
ROUTES = {
    "/": ("朝汐 · Daybreak Journal", "html"),
    "/links": ("服务入口", "html"),
    "/api/status": ("运行状态", "json"),
    "/api/routes": ("接口列表", "json"),
    "/api/mihomo": ("配置下载信息", "json"),
    "/api/mihomo.json": ("Mihomo 节点参数", "json"),
    "/mihomo.yaml": ("下载 Mihomo 配置", "yaml"),
    "/docs": ("接口说明", "html"),
}

import hmac
from http.cookies import SimpleCookie, CookieError

SESSION_KEY = secrets.token_bytes(32)
LOGIN = """<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>朝汐 · 登录</title>
<style>
body{margin:0;min-height:100svh;display:grid;place-items:center;background:#fff6e7;color:#521c17;font:16px/1.6 system-ui}
main{width:min(84%,340px)}a{color:#912c18}h1{font:36px serif}input,button{display:block;font:inherit;width:100%;box-sizing:border-box;padding:12px;border:1px solid #ccaa92;border-radius:6px;margin:10px 0 16px}button{color:white;background:#9e2818;border:0;cursor:pointer}p{min-height:3em;color:#8e2418}
</style><main><a href="/">← 朝汐</a><h1>管理登录</h1>
<form id="form" method="post"><label>节点密码<input required type="password" id="pw" autocomplete="current-password"></label>
<button id="go">登录</button><p role="status" id="msg"></p></form></main>
<script>
const form=document.querySelector('#form'), pw=document.querySelector('#pw'), go=document.querySelector('#go'), msg=document.querySelector('#msg');
if(location.search==='?session=1')msg.textContent='请允许本站使用 Cookie 后重新登录。';
if(!window.isSecureContext){go.disabled=true;msg.textContent='请使用可信 HTTPS 或本机地址登录。'}
form.onsubmit=async e=>{
 e.preventDefault();if(go.disabled)return;
 go.disabled=true;msg.textContent='验证中…';
 const controller=new AbortController(), timer=setTimeout(()=>controller.abort(),8000);
 try{
  const key=btoa(String.fromCharCode(...new TextEncoder().encode('admin:'+pw.value)));
  const r=await fetch('/links',{headers:{Authorization:'Basic '+key,'X-Daybreak-Login':'1'},signal:controller.signal});
  if(!r.ok){msg.textContent=r.status===401?'密码错误，请重试。':'登录失败，请检查服务。';return}
  location.replace('/links?session=1');
 }catch{msg.textContent='连接超时或网络异常，请重试。'}
 finally{clearTimeout(timer);pw.value='';go.disabled=false}
}
</script></html>"""


def signature(expiry):
    return hmac.new(SESSION_KEY, expiry.encode(), "sha256").hexdigest()


def valid_session(headers):
    try:
        jar = SimpleCookie()
        jar.load(headers.get("Cookie", ""))
        expiry, mac = jar["__Host-daybreak"].value.split(".", 1)
        return int(expiry) > time.time() and secrets.compare_digest(signature(expiry), mac)
    except (KeyError, ValueError, TypeError, CookieError):
        return False


def login_cookie():
    expiry = str(int(time.time()) + 1800)
    return f"__Host-daybreak={expiry}.{signature(expiry)}; Max-Age=1800; Path=/; Secure; HttpOnly; SameSite=Strict"


PANEL = """<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>服务入口 · Daybreak</title>
<style>
body{max-width:42rem;margin:8vh auto;padding:0 5%;background:#fff9f0;color:#482720;font:16px/1.7 system-ui}
a{color:#752b25}li{padding:1rem 0;border-bottom:1px solid #dfc3ad;display:flex;flex-wrap:wrap;justify-content:space-between;gap:.6rem}
ul{padding:0}button{color:inherit;background:#ffebcf;border:0;border-radius:.4rem;padding:.4rem .9rem;cursor:pointer}
code{font-size:.9rem}p{font-size:.9rem}
</style><a href="/">← Daybreak</a><h1>服务入口</h1>
<p>登录有效期 30 分钟。复制的链接不含凭据，脚本请求可使用 HTTP Basic 或发送 Authorization: Bearer &lt;PW&gt;。请通过可信 HTTPS 访问。</p>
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
        self.login_action = self.headers.get("X-Daybreak-Login", "") if path == "/links" else ""
        self.set_session = False
        if path == "/links" and not self.login_action and not self.headers.get("Authorization") and "text/html" in self.headers.get("Accept", "") and not valid_session(self.headers):
            return self.send_response_content(200, LOGIN)
        if self.login_action == "1" and self.authorized():
            self.set_session = True
            return self.respond_json({"ok": True})
        if not self.authorized() and (self.headers.get("Authorization") or not valid_session(self.headers)):
            return self.respond_json({"error": "unauthorized"}, 401)
        if path in ("/links", "/docs"):
            return self.send_response_content(200, PANEL)
        if path == "/api/routes":
            return self.respond_json({"service": "anytls-web", "default_page": "/",
                "routes": [{"name": name, "path": p, "type": kind}
                           for p, (name, kind) in ROUTES.items()]})
        proc = caddy_process
        snapshot = state
        running = snapshot["status"] == "running" and proc is not None and proc.poll() is None
        if snapshot["status"] == "running" and not running:
            snapshot = dict(status="retrying", stage="process", detail="Caddy 已退出，等待重启")
        if path == "/api/status":
            return self.respond_json(dict(snapshot,
                service="fastapi-anytls", startup_trigger=startup_trigger, entry="script" if STANDALONE else "asgi", web="running", mode=ANYTLS_MODE, deployment=DEPLOYMENT,
                listen_port=os.getenv("LISTEN_PORT"), web_port=WEB_PORT,
                base_dir=str(BASE_DIR), data_dir=str(DATA_DIR), caddy_path=str(CADDY_BIN),
                caddy_pid=proc.pid if running else None, timestamp=int(time.time())))
        if not running:
            return self.respond_json({**snapshot, "status": "not_ready", "service_status": snapshot["status"], "check": "/api/status"}, 503)
        if path == "/api/mihomo.json":
            return self.respond_json(mihomo_node(int(os.environ["LISTEN_PORT"])))
        if path == "/api/mihomo":
            return self.respond_json({"status": "ready", "download_path": "/mihomo.yaml",
                                      "json_path": "/api/mihomo.json", "file": str(MIHOMO_FILE)})
        if path == "/mihomo.yaml":
            return self.send_response_content(200, runtime_yaml, "application/yaml; charset=utf-8")

    do_HEAD = do_GET

    def handle_index(self):
        self.send_response_content(200, """<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#9a201a"><title>朝汐 · Daybreak Journal</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#fcf5e6;color:#401d18;font:16px/1.85 system-ui,sans-serif}
a{color:inherit;text-decoration:none}a:hover{text-decoration:underline;text-underline-offset:6px}
:focus-visible{outline:2px solid currentColor;outline-offset:5px}
.cover{position:relative;isolation:isolate;overflow:hidden;min-height:620px;height:89svh;max-height:1100px;color:#fff4d6;background:#ac2418}
.art{position:absolute;inset:0;width:100%;height:100%;z-index:-1}
.wrap{width:min(86%,1340px);margin:auto}
header,footer,nav,.brand,.tail,summary,.sectionhead{display:flex;align-items:center;justify-content:space-between}
header{height:100px;border-bottom:1px solid #fff0cf55}
.brand{gap:12px;font:22px Georgia,serif;letter-spacing:.02em}
nav{gap:clamp(18px,3vw,48px);font-size:14px;letter-spacing:.14em}
.intro{position:absolute;top:29%;text-shadow:0 2px 28px #85200044}
small,time,.tail{font:12px/1.6 system-ui,sans-serif;letter-spacing:.18em}
h1,h2,h3,.note{font-family:"Songti SC","Noto Serif CJK SC",STSong,serif;font-weight:500}
h1{font-size:clamp(110px,12vw,204px);line-height:1.15;margin:.1em 0 .14em;letter-spacing:.08em}
.intro p{letter-spacing:.24em;margin:0;font-size:clamp(16px,1.4vw,22px)}
.tail{position:absolute;bottom:6%;width:min(86%,1340px)}
.tail a{display:flex;gap:16px;align-items:center;padding:12px 0}.tail span{font-size:21px}
section{padding:clamp(64px,8vw,120px) 0}.sectionhead{border-bottom:1px solid #b69c82;padding-bottom:26px}
h2{font-size:clamp(32px,4vw,56px);margin:0;line-height:1.3;letter-spacing:.1em}
section small,time{color:#973a28}
details{border-bottom:1px solid #dac6ac}
summary{cursor:pointer;list-style:none;gap:24px;padding:28px 0}
summary::-webkit-details-marker{display:none}summary:after{content:"＋";font:24px system-ui;color:#a12a15}
details[open] summary:after{content:"－"}summary:hover{color:#aa3017}
h3{margin:0 auto 0 0;font-size:clamp(21px,2.3vw,34px)}
details p{max-width:38em;margin:0 0 36px;color:#614237;line-height:2}
#about{background:#761c18;color:#ffe9bb}#about small{color:#ffcd82}
.note{max-width:26em;font-size:clamp(22px,2.5vw,34px);line-height:1.8;margin:.8em 0 0}
footer{padding:26px 0;font:16px Georgia,serif}footer a{font:24px system-ui;letter-spacing:.12em;padding:10px}
@media(max-width:700px){
header{height:78px}.brand{font-size:18px;gap:7px}.brand svg{width:30px}nav{font-size:13px;gap:14px}
.intro{top:19%}h1{font-size:clamp(84px,22vw,128px)}.intro p{font-size:15px}
.art{width:170%;left:-61%;height:84%;top:16%}.cover{height:92svh;background:linear-gradient(#701222,#a6211b 16%)}
.tail,small,time{font-size:10px}.tail{bottom:4%}summary{gap:12px}.sectionhead small{letter-spacing:.08em}}
</style></head>
<body><main><div class="cover" id="top">
<svg class="art" viewBox="0 0 1440 900" preserveAspectRatio="none" aria-hidden="true">
<defs>
<linearGradient id="sky" x2="0" y2="1"><stop stop-color="#a6211b"/><stop offset=".48" stop-color="#ef481b"/><stop offset=".73" stop-color="#ffad30"/></linearGradient>
<radialGradient id="halo"><stop stop-color="#ffea74"/><stop offset=".36" stop-color="#ffb12b"/><stop offset="1" stop-color="#ff7917" stop-opacity="0"/></radialGradient>
<linearGradient id="shade"><stop stop-color="#660c20" stop-opacity=".78"/><stop offset=".57" stop-color="#ab0c0c" stop-opacity="0"/></linearGradient>
<linearGradient id="water" x2="0" y2="1"><stop stop-color="#fd7b23"/><stop offset=".46" stop-color="#ce351c"/><stop offset="1" stop-color="#5b0c19"/></linearGradient>
<linearGradient id="disc" x2="0" y2="1"><stop stop-color="#fffbd4"/><stop offset="1" stop-color="#ffd545"/></linearGradient>
</defs>
<path fill="url(#sky)" d="M0 0H1440V900H0Z"/>
<ellipse cx="1060" cy="493" rx="640" ry="590" fill="url(#halo)"/>
<path fill="url(#shade)" d="M0 0H1440V640H0Z"/>
<svg x="1060" y="510" width="1" height="1" overflow="visible"><circle id="sun" r="154" fill="url(#disc)"/></svg>
<path fill="#df4c16" opacity=".75" d="M0 454Q200 442 381 512T682 552Q750 529 821 573T996 595L1150 610Q1230 561 1283 580L1440 508V644H0Z"/>
<path fill="#b62916" d="M0 454L107 467 202 512 297 506 462 562 529 551 735 597 810 593 983 629H0ZM1082 627L1180 596 1254 592 1311 554 1440 510V637Z"/>
<path fill="url(#water)" d="M0 622H1440V900H0Z"/>
<g fill="none" stroke-linecap="round" stroke="#ffda55"><path stroke-width="2" opacity=".68" d="M994 771h65M1022 772h63M1060 833h39M1044 792h66M1033 708h50M1060 636h49M1060 722h37M1010 741h50M1060 659h34M1120 737h9M1018 774h21M1060 674h50M1008 822h61M1060 736h45M1092 841h32M1044 730h8M1060 752h14M1060 663h23M1034 653h25M1004 831h59M1060 731h39M1088 661h26M1014 846h62M1006 702h26M987 824h48M1060 708h4M1077 764h46M1060 854h14M1060 692h24M1060 724h34M1106 813h65M1060 779h25M1131 750h55M1060 659h48M1060 762h25M1060 768h57M937 837h4M1080 737h10M1039 714h17M1060 780h21M1060 742h61M1088 712h62M1060 733h23M1007 814h8M966 800h65M1039 631h59M957 842h41M1043 852h17M1060 834h65M1060 661h55M959 860h27M1078 645h58M1029 678h63M1168 845h58M1098 739h38M1060 777h4M1060 678h52M1097 848h12M1060 822h15M1004 835h36M1060 717h28M1108 785h63M1060 802h67M1060 754h60M1060 788h39M1060 748h65M1089 646h50M1123 830h25M1060 779h12M1111 777h6M1060 776h45M1084 643h51M1083 697h34M1060 668h10M1076 681h57M1108 674h60M1076 859h54M1060 676h28M1113 758h10M1146 793h10M1083 634h54M1112 708h25M1033 822h48M1016 667h48M1060 647h48M1034 640h64M1060 781h26M1060 715h47M1203 869h62M1042 724h59M1043 789h27M1096 788h58M1060 857h10M1027 779h43M1036 869h26M1090 650h50M1010 839h9M1120 726h58M1060 644h66M1023 666h63M1060 865h26M974 838h57M1097 664h16M1033 726h17M1111 733h41M1084 761h48M1151 838h64M980 780h41M1074 628h53M1036 802h64M1084 650h31M1060 698h28M1139 784h7M1060 644h6M1060 792h26M1003 811h45M1060 785h6M1030 677h29M1024 688h57M1169 848h7M1045 657h7M961 839h26M1084 656h12M1078 628h27M1060 784h25M1084 638h62M1060 741h8M1130 727h66M1165 868h13M1060 660h26M1060 648h23M1015 696h43M1031 661h19M1111 698h46M975 832h37M1126 787h22M967 807h11M966 780h31M1021 762h22M1098 703h23M1001 844h18M1060 747h63M1081 669h7M1091 728h61M1094 793h47M1132 754h23M1060 636h25M1107 745h31M1117 751h52M1092 663h44"/></g>
<path fill="#861821" d="M0 494Q80 485 173 538T327 571L422 605 520 614 643 648 782 675H0ZM1220 637L1309 612 1388 569 1440 561V637Z"/>
<path fill="#55101d" d="M0 582L174 623 255 622 342 659 449 678 534 718 658 740H0ZM1440 644L1341 682 1295 687 1241 712 1169 728H1440Z"/>
<path fill="#370e18" d="M0 681L132 707 208 748 282 754 356 781 510 812 588 846 775 900H0ZM1440 756L1339 790 1207 846 1107 874 936 900H1440Z"/>
<g fill="none" stroke="#7d2614" stroke-width="3" stroke-linecap="round">
<path d="M778 368q15 -1 23 9q4 -14 20 -20M844 323q10 1 15 7q5 -11 15 -12M736 338q9 0 15 6q2 -8 10 -11"/></g>
</svg>
<div class="wrap"><header><a class="brand" href="#top"><svg width="39" height="30" viewBox="0 0 40 30" aria-hidden="true"><path fill="currentColor" d="M4 17a16 16 0 1 1 32 0Z"/><path stroke="currentColor" stroke-width="2" d="M0 21H40M6 26H34"/></svg>Daybreak</a><nav><a href="#journal">手记</a><a href="#about">关于</a></nav></header>
<div class="intro"><small>DAYBREAK JOURNAL</small><h1>朝汐</h1><p>记下海边醒来的每一个清晨。</p></div>
<div class="tail"><a href="#journal"><span>↓</span> 阅读手记</a> <div>VOL. 01 &nbsp; / &nbsp; 初光</div></div></div></div>
<section class="wrap" id="journal"><div class="sectionhead"><h2>海岸手记</h2><small>FIELD NOTES &nbsp; / &nbsp; 03</small></div>
<details><summary><time>05:12</time><h3>灯塔熄灭之前</h3></summary><p>从家门口到防波堤，一共要下八十三级台阶。走到最后一级，灯塔的白光刚好扫过鞋面。再抬头，天边已经有了一道细细的橘色。等了两分钟，那束光没有再回来。</p></details>
<details><summary><time>05:38</time><h3>一条金色的小路</h3></summary><p>太阳从两座岛之间露出一角。一个孩子沿着沙滩来回跑，忽然停下来告诉我，无论跑多远，海上那条金色的小路总是通到他脚下。</p></details>
<details><summary><time>06:04</time><h3>早班渡轮</h3></summary><p>第一班船靠岸，船上下来三个带着空筐的人。码头的早餐摊掀开蒸笼，白雾里传来一声熟悉的招呼。今天的第一件事，是坐下来吃一顿热早饭。</p></details>
</section>
<section id="about"><div class="wrap"><small>ABOUT &nbsp; / &nbsp; 关于朝汐</small><p class="note">我住在离海八十三级台阶的地方。每天清晨，沿着同一段海岸走一走，把昨天没有看见的东西写下来。</p></div></section>
</main><footer class="wrap">© Daybreak Journal<a href="/links" aria-label="管理入口">···</a></footer>
<script>
const sun=document.querySelector('#sun');
function fitSun(){const m=sun.ownerSVGElement.getScreenCTM();if(m)sun.setAttribute('transform','scale(1 '+m.a/m.d+')')}
fitSun();window.addEventListener('resize',fitSun);
</script></body></html>
""")


def ensure_fastapi():
    """Only ASGI needs FastAPI. Keep fallback dependencies outside system Python."""
    import importlib.util
    if importlib.util.find_spec("fastapi") and importlib.util.find_spec("uvicorn"):
        return
    cache = CACHE_DIR / ("asgi-0.168.3-" + sys.implementation.cache_tag + "-" + platform.machine())
    existing = default_path(BASE_DIR, cache.name)
    if (existing / "fastapi" / "__init__.py").is_file() and (existing / "uvicorn").is_dir():
        cache = existing
    if not (cache / "fastapi" / "__init__.py").is_file():
        if os.getenv("AUTO_INSTALL", "1").lower() in ("0", "false", "off", "no"):
            raise RuntimeError("请先运行 python3 -m pip install -r requirements.txt")
        logger.info("缺少 FastAPI 或 Uvicorn，正在安装至 %s", cache)
        with tempfile.TemporaryDirectory(dir=TEMP_DIR) as scratch:
            target = Path(scratch) / "packages"
            try:
                subprocess.run([sys.executable, "-m", "pip", "install", "--disable-pip-version-check",
                                "--only-binary=:all:", "--target", str(target), "fastapi==0.168.3", "uvicorn>=0.30,<1"],
                               check=True, timeout=240, env=child_env(), cwd=DATA_DIR)
            except (OSError, subprocess.SubprocessError) as exc:
                raise RuntimeError("FastAPI 自动安装失败，请在构建阶段安装 requirements.txt") from exc
            try:
                target.rename(cache)
            except OSError:
                if not (cache / "fastapi" / "__init__.py").is_file():
                    raise
    sys.path.insert(0, str(cache))
    importlib.invalidate_caches()


import asyncio
import fcntl
from contextlib import asynccontextmanager
from socketserver import ThreadingTCPServer

ensure_fastapi()
from fastapi import FastAPI, Request, Response

STANDALONE = __name__ == "__main__"


def select_node_port():
    if STANDALONE:
        return get_listen_port()
    for value, name in ((ANYTLS_PORT, "ANYTLS_PORT"), (SERVER_PORT, "SERVER_PORT")):
        if value:
            return get_env_port(value, name)
    # During ASGI startup the web server may not have bound its socket yet.
    while True:
        with socket.socket() as sock:
            sock.bind((LISTEN_HOST, 0))
            port = sock.getsockname()[1]
        if port != WEB_PORT:
            logger.warning("自动分配节点 TCP 端口 %s，请检查公网映射。", port)
            return port


state = dict(status="inactive", stage="lifespan", detail="等待生命周期或首次请求")


def report(status, stage, detail, **fields):
    global state
    state = dict(status=status, stage=stage, detail=detail, **fields)
    logger.info("%s / %s: %s", status, stage, detail)


def permission_info(error):
    import traceback
    frames = traceback.extract_tb(error.__traceback__)
    own = [frame for frame in frames if frame.filename == __file__]
    line = own[-1].line or "" if own else ""
    checks = [
        ("os.X_OK", "check_execute", "文件权限或挂载策略不允许执行"),
        ("raise PermissionError", "check_execute", "文件权限或挂载策略不允许执行"),
        ("subprocess.", "execute", "系统拒绝启动子进程，检查程序路径及执行策略"),
        (".chmod(", "chmod", "无法设置文件执行权限"),
        (".unlink(", "remove", "无法移除旧文件，检查目录所有权"),
        (".replace(", "replace", "无法替换文件，检查目标目录写入权限"),
        ('.open("wb"', "write", "无法写入下载或解压文件"),
        ('.mkdir(', "mkdir", "无法创建目录"),
        ('.open("rb"', "read", "无法读取文件"),
        ('.exists(', "stat", "无法访问路径"),
    ]
    operation, hint = next(((op, msg) for key, op, msg in checks if key in line),
                           ("access", "系统拒绝访问，请查看服务日志"))
    return hint, dict(operation=operation, errno=error.errno,
                      path=str(error.filename) if error.filename else None,
                      target=str(error.filename2) if error.filename2 else None,
                      caddy_bin=str(CADDY_BIN), data_dir=str(DATA_DIR),
                      source_line=own[-1].lineno if own else None)


def background_service(port):
    delay = 3
    initialized = False
    while not shutdown_event.is_set():
        diagnostic = {}
        stage = "address"
        try:
            if not initialized:
                report("starting", stage, "正在确认节点地址")
                ensure_host_config()
                stage = "binary"
                report("starting", stage, "正在检查或下载 Caddy")
                download_prebuilt_caddy()
                if shutdown_event.is_set():
                    break
                stage = "config"
                report("starting", stage, "正在生成和验证配置")
                generate_caddyfile(port)
                validate_caddyfile()
                generate_configs(port)
                if PRINT_MIHOMO_CONFIG:
                    print(runtime_yaml, flush=True)
                initialized = True
            if shutdown_event.is_set():
                break
            stage = "launch"
            report("starting", stage, "正在启动 Caddy")
            proc = start_caddy()
            threading.Thread(target=monitor_caddy_output, args=(proc,), daemon=True).start()
            stage = "listen"
            address = (("127.0.0.1", web_server.tls_port) if web_server else
                       ("127.0.0.1" if LISTEN_HOST == "0.0.0.0" else LISTEN_HOST, port))
            deadline = time.monotonic() + 30
            while proc.poll() is None and not shutdown_event.is_set():
                try:
                    with socket.create_connection(address, timeout=0.4):
                        break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError("Caddy 监听超时")
                    shutdown_event.wait(0.15)
            if shutdown_event.is_set():
                break
            if proc.poll() is None:
                stage = "process"
                report("running", stage, "Caddy 已在本机监听")
                started = time.monotonic()
                while proc.poll() is None and not shutdown_event.wait(0.4):
                    if time.monotonic() - started > 30:
                        delay = 3
            if shutdown_event.is_set():
                break
            detail = f"Caddy 退出，退出码 {proc.returncode}，请查看 Caddy 日志"
        except Exception as exc:
            hints = {"address": "检查 PUBLIC_SERVER_HOST、DOMAIN 和 SNI",
                     "binary": "检查 CADDY_BIN、Linux 架构、GHCR 网络和执行权限",
                     "config": "检查 Caddyfile、证书路径和目录权限",
                     "launch": "检查进程执行权限和 Caddy 路径",
                     "listen": "检查监听地址、端口占用和 Caddy 日志"}
            detail = type(exc).__name__ + "，" + hints.get(stage, "检查 Caddy 日志")
            if isinstance(exc, PermissionError):
                hint, diagnostic = permission_info(exc)
                detail = "PermissionError，" + hint
            logger.error("Caddy 初始化失败 (%s): %s", stage, exc)
        stop_caddy()
        report("retrying", stage, detail, retry_in_seconds=delay, **diagnostic)
        if shutdown_event.wait(delay):
            break
        delay = min(60, delay * 2)


def prepare_listener():
    global WEB_HOST, WEB_PORT, web_server, web_thread
    if DEPLOYMENT not in ("wispbyte", "direct"):
        raise ValueError("DEPLOYMENT 仅支持 wispbyte 或 direct")
    WEB_HOST = "127.0.0.1"
    if not STANDALONE:
        WEB_PORT = get_env_port(os.getenv("ASGI_PORT") or PLATFORM_PORT or
                                os.getenv("UVICORN_PORT") or "8000", "ASGI_PORT")
    port = select_node_port()
    if port == WEB_PORT:
        raise ValueError("节点端口与 Uvicorn 端口冲突。请修改 ANYTLS_PORT 或留空自动分配。")
    ensure_password()
    os.environ["LISTEN_PORT"] = str(port)
    if DEPLOYMENT == "wispbyte":
        web_server = SharedWebServer((LISTEN_HOST, port))
        web_thread = threading.Thread(target=web_server.serve_forever, daemon=True)
        web_thread.start()
    logger.info("FastAPI 网页端口 %d，节点 TCP 监听 %d", WEB_PORT, port)
    return port


import atexit

_start_lock = threading.Lock()
_supervisor = None
startup_trigger = None


def run_service():
    """Keep the process lock for the lifetime of the listener and its child."""
    delay = 3
    while not shutdown_event.is_set():
        stage = "lock"
        try:
            with default_path(DATA_DIR, "service.lock").open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                try:
                    stage = "listener"
                    port = prepare_listener()
                    stage = "worker"
                    background_service(port)
                    if shutdown_event.is_set():
                        return
                    raise RuntimeError("后台线程提前退出")
                finally:
                    stop_web_server()
                    stop_caddy()
        except Exception as exc:
            if shutdown_event.is_set():
                return
            hint = {"lock": "检查 DATA_DIR 权限，使用单个 worker",
                    "listener": "检查监听地址、端口冲突及 PW 长度",
                    "worker": "检查后台日志"}[stage]
            logger.exception("后台服务启动失败 (%s)", stage)
            report("retrying", stage, f"{type(exc).__name__}，{hint}", retry_in_seconds=delay)
            if shutdown_event.wait(delay):
                return
            delay = min(60, 2 * delay)


def ensure_service(trigger):
    global _supervisor, startup_trigger
    with _start_lock:
        if _supervisor is not None and _supervisor.is_alive():
            return
        if trigger == "first_request" and shutdown_event.is_set():
            return
        shutdown_event.clear()
        startup_trigger = trigger
        report("starting", "init", "后台服务初始化中")
        _supervisor = threading.Thread(target=run_service, name="caddy-supervisor", daemon=True)
        try:
            _supervisor.start()
        except RuntimeError:
            _supervisor = None
            report("failed", "thread", "无法创建后台线程，请检查运行平台限制")
            logger.exception("平台无法启动后台线程")


def shutdown_service():
    with _start_lock:
        shutdown_event.set()
        worker = _supervisor
    if worker is not None and worker.is_alive():
        worker.join(timeout=3)
        if worker.is_alive():
            # Network downloads may outlast the HTTP server's shutdown budget.
            stop_caddy()


atexit.register(shutdown_service)


@asynccontextmanager
async def lifespan(application):
    ensure_service("lifespan")
    try:
        yield
    finally:
        await asyncio.to_thread(shutdown_service)


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


class HostedRoutes(WebRoutes):
    def __init__(self, request):
        self.headers = request.headers
        self.command = request.method
        self.path = request.url.path

    def send_response_content(self, status_code, content, content_type="text/html; charset=utf-8"):
        headers = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
                   "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff",
                   "Content-Type": content_type}
        if status_code == 401 and not self.login_action:
            headers["WWW-Authenticate"] = 'Basic realm="Daybreak", charset="UTF-8"'
        if getattr(self, "set_session", False):
            headers["Set-Cookie"] = login_cookie()
        if content_type.startswith("application/yaml"):
            headers["Content-Disposition"] = 'attachment; filename="mihomo.yaml"'
        self.response = Response(content, status_code=status_code, headers=headers)
        if self.command == "HEAD":
            self.response.body = b""


@app.api_route("/{path:path}", methods=["GET", "HEAD"], include_in_schema=False)
async def hosted_web(request: Request):
    ensure_service("first_request")
    handler = HostedRoutes(request)
    handler.do_GET()
    return handler.response


class SharedWebServer(ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True
    def __init__(self, address):
        self.connections = threading.BoundedSemaphore(256)
        super().__init__(address, None)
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
                self.relay(request, self.tls_port)
            elif first_byte:
                self.relay(request, WEB_PORT)
        except OSError as exc:
            logger.debug("共享端口连接结束：%s", exc)
        finally:
            request.close()
            self.connections.release()
    def relay(self, client, target_port):
        with socket.create_connection(("127.0.0.1", target_port), timeout=5) as upstream, \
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


def stop_web_server():
    global web_server, web_thread
    if web_server is not None:
        try:
            if web_thread and web_thread.is_alive():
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
        caddy_process = subprocess.Popen(command, cwd=str(DATA_DIR), env=child_env(env), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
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


def main():
    global WEB_PORT
    import uvicorn
    # Reserve the internal port before selecting the public TCP port.
    with socket.socket() as backend:
        backend.bind(("127.0.0.1", 0))
        WEB_PORT = backend.getsockname()[1]
        server = uvicorn.Server(uvicorn.Config(app, lifespan="on", access_log=False,
                                               proxy_headers=False, workers=1))
        server.run(sockets=[backend])
        if not server.started:
            raise SystemExit(1)


if __name__ == "__main__":
    main()
