#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
AnyTLS + Website single-port manager
- One TCP listener: Caddy + caddy-anytls listener wrapper
- HTTPS website: /
- Python endpoint: /py
- Status endpoint: /api/status
- Supports IPv4/IPv6 bind, automatic public IP detection, domain/IP server address
- Port priority: ANYTLS_PORT > SERVER_PORT > PORT > auto
- No root, systemd, pip or apt required

Required for shared HTTPS + AnyTLS listener:
  DOMAIN            Domain covered by the TLS certificate
  ANYTLS_PASSWORD   Optional; auto-generated if empty
  TLS_CERT_B64      Base64 PEM fullchain certificate
  TLS_KEY_B64       Base64 PEM private key

Optional:
  ANYTLS_MODE=ip|domain          default ip
  ANYTLS_SERVER                  explicit server address (IP or domain)
  ANYTLS_SNI                     defaults to DOMAIN
  ANYTLS_PORT / SERVER_PORT / PORT
  LISTEN_HOST=0.0.0.0
"""

import base64
import ipaddress
import json
import logging
import os
import re
import secrets
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

# ============================================================
# 连接模式配置
# ============================================================
ANYTLS_MODE = "ip"                  # 连接模式：ip = IP 地址模式；domain = 域名模式
SERVER_HOST = ""                    # 服务器地址：留空时自动获取公网 IP；也可以手动填写 IP 或域名
PUBLIC_SERVER_HOST = ""             # 公网服务器地址覆盖：可填写 Koyeb TCP Proxy 分配的公网域名
PUBLIC_SERVER_PORT = ""             # 公网端口覆盖：可填写 Koyeb TCP Proxy 分配的公网端口
ANYTLS_PORT = ""                    # AnyTLS 监听端口：留空时依次检查 SERVER_PORT、PORT，最后自动分配
PASSWORD = "JJjsjdhi9YUhw9472013hhfj092074"                       # AnyTLS 连接密码：留空时自动生成高强度随机密码
SNI = ""                             # TLS SNI 域名：留空时自动使用 DOMAIN
# 域名与监听配置
DOMAIN = ""                          # 网站域名：同端口 HTTPS + AnyTLS 共存必填，需配置有效 TLS 证书
LISTEN_HOST = "0.0.0.0"             # 服务监听地址：0.0.0.0 表示监听所有 IPv4 网卡
WEB_HOST = "127.0.0.1"              # Python 网站服务监听地址：127.0.0.1 表示仅允许本机访问
WEB_PORT = 8080                      # Python 网站服务内部端口：用于处理 HTML 页面、/py 和 API 请求

RESTART_DELAY = 5
MAX_RESTART_DELAY = 60
HTTP_TIMEOUT = 8
PUBLIC_IPV4_URL = "https://api.ipify.org"
PUBLIC_IPV6_URL = "https://api6.ipify.org"
USER_AGENT = "AnyTLS-Multiplex-Manager/3.0"

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "anytls"
CERT_DIR = Path(os.getenv("CERT_DIR", str(BASE_DIR / "certs")))
CADDYFILE = BASE_DIR / "Caddyfile"
CONFIG_FILE = DATA_DIR / "config.json"
MIHOMO_FILE = DATA_DIR / "mihomo.yaml"
LOG_FILE = DATA_DIR / "manager.log"

# ============================================================
# 第 2/5 部分 — 环境变量、日志与基础工具
# ============================================================

ANYTLS_MODE = os.getenv("ANYTLS_MODE", ANYTLS_MODE).strip().lower()
SERVER_HOST = os.getenv("ANYTLS_SERVER", SERVER_HOST).strip()
PUBLIC_SERVER_HOST = os.getenv("ANYTLS_PUBLIC_SERVER", PUBLIC_SERVER_HOST).strip()
PUBLIC_SERVER_PORT = os.getenv("ANYTLS_PUBLIC_PORT", PUBLIC_SERVER_PORT).strip()
DOMAIN = os.getenv("DOMAIN", DOMAIN).strip()
SNI = os.getenv("ANYTLS_SNI", SNI).strip() or DOMAIN
LISTEN_HOST = os.getenv("LISTEN_HOST", LISTEN_HOST).strip()
WEB_HOST = os.getenv("WEB_HOST", WEB_HOST).strip()
WEB_PORT = int(os.getenv("WEB_PORT", str(WEB_PORT)))
PASSWORD = os.getenv("ANYTLS_PASSWORD", "").strip() or PASSWORD.strip()

for name in ("ANYTLS_PORT", "SERVER_PORT", "PORT"):
    if os.getenv(name, "").strip():
        # Keep priority handling in get_listen_port(); do not overwrite config.
        pass

DATA_DIR.mkdir(parents=True, exist_ok=True)
CERT_DIR.mkdir(parents=True, exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler(LOG_FILE, encoding="utf-8"),
    ],
)
logger = logging.getLogger("AnyTLS-多协议入口")

shutdown_requested = False
children = []
web_server = None
web_thread = None


def http_text(url):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as response:
        return response.read().decode("utf-8").strip()


def valid_port(value, variable_name):
    try:
        port = int(value)
    except (TypeError, ValueError):
        raise RuntimeError(f"环境变量 {variable_name} 设置的端口无效：{value}")
    if not 1 <= port <= 65535:
        raise RuntimeError(f"环境变量 {variable_name} 的端口超出有效范围（1-65535）：{port}")
    return port


def get_listen_port():
    # 保持原有端口优先级：ANYTLS_PORT > SERVER_PORT > PORT。
    candidates = [
        ("ANYTLS_PORT", os.getenv("ANYTLS_PORT", "").strip() or ANYTLS_PORT),
        ("SERVER_PORT", os.getenv("SERVER_PORT", "").strip()),
        ("PORT", os.getenv("PORT", "").strip()),
    ]
    for name, value in candidates:
        if value:
            port = valid_port(value, name)
            logger.info("使用环境变量 %s 指定监听端口：%s", name, port)
            return port

    # 优先向操作系统申请一个可用的 IPv4/IPv6 双栈 TCP 端口。
    sock = None
    try:
        sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        sock.bind(("::", 0))
        port = sock.getsockname()[1]
        logger.info("已自动分配 IPv4/IPv6 双栈候选端口：%s", port)
        return port
    except OSError:
        pass
    finally:
        if sock:
            sock.close()

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock4:
        sock4.bind((LISTEN_HOST, 0))
        port = sock4.getsockname()[1]
    logger.warning("IPv6 端口分配不可用，改用 IPv4 候选端口：%s", port)
    return port


def detect_public_ips():
    ipv4 = ""
    ipv6 = ""
    try:
        ipv4 = http_text(PUBLIC_IPV4_URL)
        ipaddress.IPv4Address(ipv4)
    except Exception as exc:
        logger.warning("公网 IPv4 地址获取失败：%s", exc)
        ipv4 = ""

    try:
        ipv6 = http_text(PUBLIC_IPV6_URL)
        ipaddress.IPv6Address(ipv6)
    except Exception as exc:
        logger.info("未获取到可用的公网 IPv6 地址：%s", exc)
        ipv6 = ""

    return ipv4, ipv6


def validate_password(password):
    # Keep Caddyfile token substitution safe and predictable.
    if not re.fullmatch(r"[A-Za-z0-9_-]{8,128}", password):
        raise RuntimeError(
            "AnyTLS 密码长度必须为 8-128 位，且只能包含英文字母、数字、下划线或连字符"
        )


def write_b64_secret(env_name, target):
    value = os.getenv(env_name, "").strip()
    if not value:
        raise RuntimeError(f"缺少必要的环境变量：{env_name}")
    try:
        data = base64.b64decode(value, validate=True)
    except Exception as exc:
        raise RuntimeError(f"环境变量 {env_name} 不是有效的 Base64 编码") from exc
    if not data:
        raise RuntimeError(f"环境变量 {env_name} 解码后内容为空")
    path = Path(target)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(0o600)


# ============================================================
# 第 3/5 部分 — Python 网站服务（/ 和 /py）
# ============================================================

class WebHandler(BaseHTTPRequestHandler):
    server_version = "MultiplexWeb/1.0"

    def send_json(self, status, payload):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def send_html(self, status, html):
        body = html.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlparse(self.path).path

        if path == "/":
            return self.send_html(200, """<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AnyTLS Service</title>
<style>
body{font:16px system-ui,sans-serif;max-width:760px;margin:12vh auto;padding:24px;line-height:1.7}
code{background:#f1f3f5;padding:3px 7px;border-radius:5px}
</style></head><body>
<h1>服务运行正常</h1>
<p>网站与 AnyTLS 共用同一个 TCP/TLS 入口。</p>
<ul><li>首页：<code>/</code></li><li>Python：<code>/py</code></li>
<li>状态：<code>/api/status</code></li></ul></body></html>""")

        if path == "/py" or path.startswith("/py/"):
            return self.send_json(200, {
                "service": "python",
                "status": "ok",
                "path": path,
                "time": datetime.now().isoformat(),
            })

        if path == "/api/status":
            return self.send_json(200, {
                "status": "ok",
                "service": "anytls-website-multiplexer",
                "time": datetime.now().isoformat(),
            })

        return self.send_json(404, {"error": "Not Found", "path": path})

    def log_message(self, fmt, *args):
        logger.info("[网页请求] " + fmt, *args)


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def start_web_server():
    global web_server, web_thread
    web_server = ReusableThreadingHTTPServer((WEB_HOST, WEB_PORT), WebHandler)
    web_thread = threading.Thread(target=web_server.serve_forever, daemon=True)
    web_thread.start()
    logger.info("Python 网站服务已启动，监听地址：%s:%s", WEB_HOST, WEB_PORT)


# ============================================================
# 第 4/5 部分 — Caddy 配置、Mihomo 配置与连接信息
# ============================================================

def configure_server_address(ipv4, ipv6):
    mode = ANYTLS_MODE
    if mode not in ("ip", "domain"):
        raise RuntimeError("ANYTLS_MODE 必须设置为 ip 或 domain")

    if not DOMAIN:
        raise RuntimeError(
            "同端口 HTTPS + AnyTLS 共存模式必须配置 DOMAIN。"
            "即使使用 IP 连接模式，DOMAIN 仍然用于提供 TLS SNI 和证书域名。"
        )
    if not SNI:
        raise RuntimeError("必须配置 ANYTLS_SNI 或 DOMAIN")

    if SERVER_HOST:
        server_host = SERVER_HOST
    elif mode == "domain":
        server_host = DOMAIN
    else:
        # 优先使用 IPv4，以兼容更多客户端；同时检测并输出 IPv6 地址。
        server_host = ipv4 or ipv6
        if not server_host:
            raise RuntimeError("无法自动获取公网 IPv4 或 IPv6 地址，请手动设置 ANYTLS_SERVER")

    try:
        ipaddress.ip_address(server_host.strip("[]"))
        is_ip = True
    except ValueError:
        is_ip = False

    if mode == "domain" and not is_ip and not SERVER_HOST:
        server_host = DOMAIN

    return server_host, ipv4, ipv6


def write_caddy_environment(port):
    # Caddyfile 保持静态配置；Caddy 从当前进程环境变量中读取以下参数。
    os.environ["LISTEN_PORT"] = str(port)
    os.environ["WEB_PORT"] = str(WEB_PORT)
    os.environ["DOMAIN"] = DOMAIN
    os.environ["ANYTLS_SNI"] = SNI
    os.environ["ANYTLS_PASSWORD"] = PASSWORD
    os.environ["TLS_CERT_FILE"] = str(CERT_DIR / "fullchain.pem")
    os.environ["TLS_KEY_FILE"] = str(CERT_DIR / "privkey.pem")

    if not CADDYFILE.is_file():
        raise RuntimeError(f"未找到 Caddy 配置文件：{CADDYFILE}")


def generate_configs(port, server_host, ipv4, ipv6):
    public_host = PUBLIC_SERVER_HOST or server_host
    public_port = valid_port(PUBLIC_SERVER_PORT, "ANYTLS_PUBLIC_PORT") if PUBLIC_SERVER_PORT else port
    config = {
        "mode": ANYTLS_MODE,
        "server": public_host,
        "server_port": public_port,
        "container_server": server_host,
        "server_ipv4": ipv4,
        "server_ipv6": ipv6,
        "domain": DOMAIN,
        "sni": SNI,
        "listen": LISTEN_HOST,
        "port": port,
        "password": PASSWORD,
        "created_at": datetime.now().isoformat(),
        "note": "如果使用 Koyeb TCP Proxy，请使用平台分配的公网代理域名和公网代理端口进行连接。",
    }
    CONFIG_FILE.write_text(json.dumps(config, ensure_ascii=False, indent=2), encoding="utf-8")
    CONFIG_FILE.chmod(0o600)

    # Mihomo 使用选定的服务器地址；IPv6 地址可以直接作为 server 字段的值。
    mihomo = {
        "proxies": [{
            "name": "AnyTLS-多协议入口",
            "type": "anytls",
            "server": public_host,
            "port": public_port,
            "password": PASSWORD,
            "sni": SNI,
            "udp": True,
            "skip-cert-verify": False,
        }]
    }
    # 不依赖 PyYAML，直接生成兼容 YAML 格式的配置。
    lines = [
        "proxies:",
        "  - name: AnyTLS-Multiplex",
        "    type: anytls",
        f"    server: {json.dumps(public_host, ensure_ascii=False)}",
        f"    port: {public_port}",
        f"    password: {json.dumps(PASSWORD)}",
        f"    sni: {json.dumps(SNI)}",
        "    udp: true",
        "    skip-cert-verify: false",
    ]
    MIHOMO_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")
    MIHOMO_FILE.chmod(0o600)


def print_connection_info(port, server_host, ipv4, ipv6):
    print("\n" + "=" * 64)
    print("             AnyTLS + 网站多协议入口管理器")
    print("=" * 64)
    print(f"模式：{ANYTLS_MODE}")
    print(f"容器检测到的连接地址：{server_host}")
    print(f"客户端公网地址：{PUBLIC_SERVER_HOST or server_host}")
    print(f"客户端公网端口：{PUBLIC_SERVER_PORT or port}")
    print(f"公网 IPv4：{ipv4 or '不可用'}")
    print(f"公网 IPv6：{ipv6 or '不可用'}")
    print(f"网站域名：{DOMAIN}")
    print(f"AnyTLS SNI：{SNI}")
    print(f"容器监听：{LISTEN_HOST}:{port}")
    print(f"Python 内部端口：{WEB_HOST}:{WEB_PORT}")
    print(f"AnyTLS 密码：{PASSWORD}")
    print("-" * 64)
    print(f"Mihomo 配置：{MIHOMO_FILE}")
    print(f"服务端配置：{CONFIG_FILE}")
    print(f"运行日志：{LOG_FILE}")
    print("=" * 64)
    print("网站路径：/  |  /py  |  /api/status")
    print("说明：Koyeb TCP Proxy 的公网主机名和端口由平台分配；请设置 ANYTLS_PUBLIC_SERVER / ANYTLS_PUBLIC_PORT。")
    print("说明：容器支持 IPv4/IPv6 双栈监听，不代表部署平台一定提供公网 IPv6。")
    print()


# ============================================================
# 第 5/5 部分 — 进程监控与主程序
# ============================================================

def stop_all(*_):
    global shutdown_requested
    shutdown_requested = True
    logger.warning("收到停止服务请求")

    if web_server:
        try:
            web_server.shutdown()
            web_server.server_close()
        except Exception:
            pass

    for proc in children:
        if proc.poll() is None:
            proc.terminate()

    deadline = time.monotonic() + 10
    for proc in children:
        if proc.poll() is None:
            try:
                proc.wait(timeout=max(0.1, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def start_caddy():
    command = [
        "/usr/bin/caddy", "run",
        "--config", str(CADDYFILE),
        "--adapter", "caddyfile",
    ]
    logger.info("正在启动 Caddy / AnyTLS 监听服务")
    proc = subprocess.Popen(
        command,
        stdin=subprocess.DEVNULL,
        stdout=sys.stdout,
        stderr=subprocess.STDOUT,
        cwd=str(BASE_DIR),
        env=os.environ.copy(),
    )
    time.sleep(2)
    if proc.poll() is not None:
        raise RuntimeError(f"Caddy 启动失败，退出代码：{proc.returncode}")
    logger.info("Caddy 启动成功，进程 PID：%s", proc.pid)
    return proc


def supervise_caddy():
    delay = RESTART_DELAY
    while not shutdown_requested:
        proc = None
        try:
            proc = start_caddy()
            children.append(proc)
            delay = RESTART_DELAY

            while not shutdown_requested:
                code = proc.poll()
                if code is not None:
                    logger.error("Caddy 意外退出，退出代码：%s", code)
                    break
                time.sleep(2)
        except Exception:
            logger.exception("Caddy 运行过程中发生异常")
        finally:
            if proc and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            if proc in children:
                children.remove(proc)

        if shutdown_requested:
            break
        logger.warning("将在 %s 秒后重新启动 Caddy", delay)
        end = time.monotonic() + delay
        while not shutdown_requested and time.monotonic() < end:
            time.sleep(0.5)
        delay = min(delay * 2, MAX_RESTART_DELAY)

def main():
    global PASSWORD
    signal.signal(signal.SIGTERM, stop_all)
    signal.signal(signal.SIGINT, stop_all)
    logger.info("=" * 60)
    logger.info("AnyTLS 多协议管理服务正在启动")
    if not PASSWORD:
        PASSWORD = secrets.token_urlsafe(24)
        logger.info("未设置 AnyTLS 密码，已自动生成随机密码")
    validate_password(PASSWORD)
    # ===== 备注：按连接模式检查证书 =====
    if ANYTLS_MODE == "domain":
        if not DOMAIN:
            raise RuntimeError("域名模式必须设置 DOMAIN")
        write_b64_secret("TLS_CERT_B64", CERT_DIR / "fullchain.pem")
        write_b64_secret("TLS_KEY_B64", CERT_DIR / "privkey.pem")
    elif ANYTLS_MODE == "ip":
        logger.info("当前为 IP 模式，不强制要求 DOMAIN")
    else:
        raise RuntimeError("ANYTLS_MODE 只能设置为 ip 或 domain")
    # ===== 备注：初始化端口和公网地址 =====
    port = get_listen_port()
    ipv4, ipv6 = detect_public_ips()
    server_host, ipv4, ipv6 = configure_server_address(ipv4, ipv6)
    # ===== 备注：生成配置并启动网站 =====
    write_caddy_environment(port)
    generate_configs(port, server_host, ipv4, ipv6)
    start_web_server()
    print_connection_info(port, server_host, ipv4, ipv6)
    # ===== 备注：保持 Caddy 长期运行 =====
    try:
        supervise_caddy()
    finally:
        stop_all()
        logger.info("管理服务已停止")



if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        logger.exception("Startup failed: %s", exc)
        sys.exit(1)

