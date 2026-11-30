import os
import sys
import json
import time
import socket
import secrets
import logging
import signal
import subprocess
import threading
import urllib.request
import urllib.error
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse
# ==================== 环境变量配置 ====================
# 保留原有环境变量名称和读取方式
ANYTLS_MODE = os.getenv("ANYTLS_MODE", "ip").strip().lower()
SERVER_HOST = os.getenv("SERVER_HOST", "").strip()
PUBLIC_SERVER_HOST = os.getenv("PUBLIC_SERVER_HOST", "").strip()
PUBLIC_SERVER_PORT = os.getenv("PUBLIC_SERVER_PORT", "").strip()
ANYTLS_PORT = os.getenv("ANYTLS_PORT", "").strip()
SERVER_PORT = os.getenv("SERVER_PORT", "").strip()
# 平台注入端口，优先级高于原来的自定义端口
PLATFORM_PORT = os.getenv("PORT", "").strip()
# 监听地址
LISTEN_HOST = os.getenv("LISTEN_HOST", "0.0.0.0").strip()
WEB_HOST = os.getenv("WEB_HOST", "127.0.0.1").strip()
WEB_PORT = int(os.getenv("WEB_PORT", "8080"))
# SNI 兼容原来的 SNI，同时支持 ANYTLS_SNI
SNI = os.getenv("SNI", os.getenv("ANYTLS_SNI", "")).strip()
DOMAIN = os.getenv("DOMAIN", "").strip()
# 密码兼容 ANYTLS_PASSWORD 和旧 PASSWORD 环境变量
PASSWORD = os.getenv("ANYTLS_PASSWORD", os.getenv("PASSWORD", "")).strip()
# Mihomo 自签名证书验证选项
MIHOMO_SKIP_CERT_VERIFY = os.getenv(
    "MIHOMO_SKIP_CERT_VERIFY",
    "true"
).strip().lower() in ("1", "true", "yes", "on")
# ==================== 路径配置 ====================
BASE_DIR = Path(__file__).resolve().parent
# 保留原有目录结构，同时支持环境变量自定义
DATA_DIR = Path(os.getenv("DATA_DIR", str(BASE_DIR / "anytls"))).expanduser()
CERT_DIR = Path(os.getenv("CERT_DIR", str(BASE_DIR / "certs"))).expanduser()
CADDYFILE = Path(os.getenv("CADDYFILE", str(BASE_DIR / "Caddyfile"))).expanduser()
CONFIG_FILE = Path(os.getenv("CONFIG_FILE", str(DATA_DIR / "config.json"))).expanduser()
MIHOMO_FILE = Path(os.getenv("MIHOMO_FILE", str(DATA_DIR / "mihomo.yaml"))).expanduser()
LOG_FILE = Path(os.getenv("LOG_FILE", str(DATA_DIR / "app.log"))).expanduser()
# Caddy 默认使用项目目录下的 .local/bin/caddy
# 兼容原来通过 CADDY_BIN 自定义二进制路径的方式
CADDY_BIN = Path(os.getenv("CADDY_BIN", str(BASE_DIR / ".local" / "bin" / "caddy"))).expanduser()
# Caddy 内部数据目录，保存 internal CA 等数据
CADDY_DATA_DIR = Path(os.getenv("CADDY_DATA_DIR", str(DATA_DIR / "caddy"))).expanduser()
CADDY_CONFIG_DIR = Path(os.getenv("CADDY_CONFIG_DIR", str(DATA_DIR / "caddy-config"))).expanduser()
# 相对路径统一以项目目录为基准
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
for directory in (DATA_DIR, CERT_DIR, CADDY_DATA_DIR, CADDY_CONFIG_DIR, CADDY_BIN.parent):
    directory.mkdir(parents=True, exist_ok=True)
# ==================== 日志配置 ====================
LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler(LOG_FILE, encoding="utf-8")
    ]
)
logger = logging.getLogger("anytls-app")
# ==================== 全局运行状态 ====================
caddy_process = None
web_server = None
web_thread = None
shutdown_event = threading.Event()
# ==================== 基础工具函数 ====================
def get_env_port(value, name):
    """读取并验证端口环境变量。"""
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
    """获取外部监听端口，优先使用平台注入的 PORT。"""
    candidates = (
        (PLATFORM_PORT, "PORT"),
        (ANYTLS_PORT, "ANYTLS_PORT"),
        (SERVER_PORT, "SERVER_PORT")
    )
    for value, name in candidates:
        port = get_env_port(value, name)
        if port is not None:
            logger.info("外部监听端口：%s（来源：%s）", port, name)
            return port
    raise RuntimeError(
        "未检测到外部监听端口，请配置 PORT、ANYTLS_PORT 或 SERVER_PORT。"
    )
def get_caddy_binary():
    """获取 Caddy 二进制文件路径。"""
    return CADDY_BIN
def ensure_password():
    """读取自定义密码，没有配置时自动生成随机密码。"""
    global PASSWORD
    if not PASSWORD:
        PASSWORD = secrets.token_hex(16)
        logger.warning("未设置 ANYTLS_PASSWORD，已自动生成随机密码。")
    if len(PASSWORD) < 8:
        raise ValueError("AnyTLS 密码长度不能少于 8 个字符。")
    return PASSWORD
def ensure_host_config():
    """检查运行模式、SNI 和域名配置。"""
    global DOMAIN
    if ANYTLS_MODE not in ("ip", "domain"):
        raise ValueError("ANYTLS_MODE 仅支持 ip 或 domain。")
    if not SNI:
        raise ValueError(
            "缺少 SNI 配置，请设置 SNI 或 ANYTLS_SNI，"
            "并使用自己控制的域名。"
        )
    if not DOMAIN:
        DOMAIN = SNI
    return DOMAIN
def check_local_port(port, host="127.0.0.1"):
    """检查本地端口是否已被占用。"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(1)
        return sock.connect_ex((host, int(port))) == 0
    finally:
        sock.close()
def write_json(path, data):
    """安全写入 JSON 文件。"""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = path.with_suffix(path.suffix + ".tmp")
    with temporary_path.open("w", encoding="utf-8") as file:
        json.dump(data, file, ensure_ascii=False, indent=2)
    temporary_path.replace(path)
def get_public_ip():
    """尝试获取当前容器的公网 IPv4 地址。"""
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
            with urllib.request.urlopen(request, timeout=5) as response:
                result = response.read().decode("utf-8").strip()
            socket.inet_aton(result)
            return result
        except Exception as exc:
            logger.debug("获取公网 IP 失败（%s）：%s", url, exc)
    return ""
# ==================== Caddy 环境变量 ====================
def write_caddy_environment(listen_port):
    """向 Caddy 注入运行环境变量。"""
    os.environ["LISTEN_HOST"] = LISTEN_HOST
    os.environ["LISTEN_PORT"] = str(listen_port)
    os.environ["WEB_HOST"] = WEB_HOST
    os.environ["WEB_PORT"] = str(WEB_PORT)
    os.environ["DOMAIN"] = DOMAIN
    os.environ["ANYTLS_SNI"] = SNI
    os.environ["ANYTLS_PASSWORD"] = ensure_password()
    os.environ["XDG_DATA_HOME"] = str(CADDY_DATA_DIR)
    os.environ["XDG_CONFIG_HOME"] = str(CADDY_CONFIG_DIR)
    logger.info("Caddy 环境变量已配置。")
# ==================== Caddyfile 自动生成 ====================
def generate_caddyfile(listen_port):
    """自动生成支持 AnyTLS 和 HTTPS 回落的 Caddyfile。"""
    write_caddy_environment(listen_port)
    caddyfile_content = r'''
{
    servers :{$LISTEN_PORT} {
        listener_wrappers {
            anytls {
                sni {$ANYTLS_SNI}
                user default {$ANYTLS_PASSWORD}
                fallback true
            }
        }
    }
}
{$DOMAIN}:{$LISTEN_PORT} {
    tls internal
    @py path /py /py/*
    handle @py {
        reverse_proxy {$WEB_HOST}:{$WEB_PORT}
    }
    @status path /api/status
    handle @status {
        reverse_proxy {$WEB_HOST}:{$WEB_PORT}
    }
    handle {
        reverse_proxy {$WEB_HOST}:{$WEB_PORT}
    }
}
'''.strip() + "\n"
    CADDYFILE.parent.mkdir(parents=True, exist_ok=True)
    temporary_file = CADDYFILE.with_suffix(CADDYFILE.suffix + ".tmp")
    temporary_file.write_text(caddyfile_content, encoding="utf-8")
    temporary_file.replace(CADDYFILE)
    logger.info("Caddyfile 已生成：%s", CADDYFILE)
    return CADDYFILE
# ==================== 服务器地址处理 ====================
def get_server_host():
    """获取客户端使用的服务器地址。"""
    if PUBLIC_SERVER_HOST:
        return PUBLIC_SERVER_HOST
    if SERVER_HOST:
        return SERVER_HOST
    public_ip = get_public_ip()
    if public_ip:
        return public_ip
    return DOMAIN
def get_server_port(listen_port):
    """获取客户端连接端口，支持公网端口映射。"""
    if PUBLIC_SERVER_PORT:
        return get_env_port(PUBLIC_SERVER_PORT, "PUBLIC_SERVER_PORT")
    return listen_port
def get_connection_info(listen_port):
    """整理 AnyTLS 客户端连接参数。"""
    host = get_server_host()
    port = get_server_port(listen_port)
    return {
        "server": host,
        "port": port,
        "password": ensure_password(),
        "sni": SNI,
        "domain": DOMAIN,
        "mode": ANYTLS_MODE
    }
# ==================== Caddy 配置检查 ====================
def check_caddyfile():
    """检查 Caddyfile 是否存在且内容非空。"""
    if not CADDYFILE.exists():
        raise FileNotFoundError(f"Caddyfile 不存在：{CADDYFILE}")
    if CADDYFILE.stat().st_size == 0:
        raise RuntimeError("Caddyfile 内容为空。")
    return True
def check_caddy_binary():
    """检查 Caddy 二进制文件是否存在及可执行。"""
    caddy_bin = get_caddy_binary()
    if not caddy_bin.exists():
        raise FileNotFoundError(
            f"Caddy 二进制文件不存在：{caddy_bin}\n"
            "请将带有 caddy-anytls listener wrapper 插件的 Caddy "
            "放入 .local/bin/caddy，或通过 CADDY_BIN 指定路径。"
        )
    if not caddy_bin.is_file():
        raise RuntimeError(f"Caddy 路径不是文件：{caddy_bin}")
    if not os.access(caddy_bin, os.X_OK):
        try:
            caddy_bin.chmod(caddy_bin.stat().st_mode | 0o111)
        except OSError as exc:
            raise PermissionError(
                f"Caddy 文件没有执行权限，且无法修改权限：{caddy_bin}"
            ) from exc
    if not os.access(caddy_bin, os.X_OK):
        raise PermissionError(f"Caddy 文件不可执行：{caddy_bin}")
    return caddy_bin
# ==================== Caddy 配置验证 ====================
def validate_caddyfile():
    """调用 Caddy validate 验证配置文件。"""
    caddy_bin = check_caddy_binary()
    check_caddyfile()
    command = [
        str(caddy_bin),
        "validate",
        "--config",
        str(CADDYFILE),
        "--adapter",
        "caddyfile"
    ]
    try:
        result = subprocess.run(
            command,
            cwd=str(BASE_DIR),
            env=os.environ.copy(),
            capture_output=True,
            text=True,
            timeout=30
        )
    except PermissionError as exc:
        raise RuntimeError(
            "系统禁止执行 Caddy 二进制文件。"
            "即使文件具有执行权限，也可能受到容器 noexec 或安全策略限制。"
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("Caddy 配置验证超时。") from exc
    if result.returncode != 0:
        details = (result.stderr or result.stdout or "没有返回错误详情").strip()
        raise RuntimeError(f"Caddy 配置验证失败：\n{details}")
    logger.info("Caddy 配置验证通过。")
    return True
# ==================== Web 页面处理 ====================
class WebHandler(BaseHTTPRequestHandler):
    """处理 Web 首页、Python 页面和状态接口。"""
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
        self.wfile.write(content)
    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/api/status":
            self.handle_status()
            return
        if path in ("/py", "/py/"):
            self.handle_python_page()
            return
        if path == "/":
            self.handle_index()
            return
        self.send_response_content(404, "404 Not Found", "text/plain; charset=utf-8")
    def handle_index(self):
        """Web 首页。"""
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
        self.send_response_content(200, html)
    def handle_python_page(self):
        """Python 服务展示页面。"""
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
        """返回服务状态 JSON。"""
        data = {
            "status": "running",
            "service": "anytls",
            "web": "running",
            "mode": ANYTLS_MODE,
            "listen_port": os.getenv("LISTEN_PORT", ""),
            "web_port": WEB_PORT,
            "timestamp": int(time.time())
        }
        self.send_response_content(
            200,
            json.dumps(data, ensure_ascii=False),
            "application/json; charset=utf-8"
        )
    def do_HEAD(self):
        path = urlparse(self.path).path
        if path in ("/", "/py", "/py/", "/api/status"):
            self.send_response(200)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()
# ==================== Mihomo 配置生成 ====================
def generate_mihomo_config(listen_port):
    """生成 Mihomo AnyTLS 客户端配置。"""
    connection = get_connection_info(listen_port)
    server = connection["server"]
    port = connection["port"]
    password = connection["password"]
    sni = connection["sni"]
    skip_verify = "true" if MIHOMO_SKIP_CERT_VERIFY else "false"
    content = f'''mixed-port: 7890
allow-lan: false
mode: rule
log-level: info
proxies:
  - name: "AnyTLS-Server"
    type: anytls
    server: "{server}"
    port: {port}
    password: "{password}"
    sni: "{sni}"
    skip-cert-verify: {skip_verify}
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
    temporary_file = MIHOMO_FILE.with_suffix(MIHOMO_FILE.suffix + ".tmp")
    temporary_file.write_text(content, encoding="utf-8")
    temporary_file.replace(MIHOMO_FILE)
    logger.info("Mihomo 配置已生成：%s", MIHOMO_FILE)
    if MIHOMO_SKIP_CERT_VERIFY:
        logger.warning(
            "Mihomo 已启用 skip-cert-verify。"
            "连接仍然加密，但不会验证服务器证书身份。"
        )
    return MIHOMO_FILE
# ==================== AnyTLS 配置生成 ====================
def generate_configs(listen_port):
    """生成服务端连接信息和 Mihomo 配置。"""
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
        "caddyfile": str(CADDYFILE)
    }
    write_json(CONFIG_FILE, config)
    generate_mihomo_config(listen_port)
    return config
# ==================== Web 服务启动 ====================
def start_web_server():
    """启动内部 Python HTTP 服务。"""
    global web_server, web_thread
    if web_server is not None:
        logger.warning("Python Web 服务已经启动。")
        return web_server
    if check_local_port(WEB_PORT, WEB_HOST):
        raise RuntimeError(
            f"Python Web 端口 {WEB_HOST}:{WEB_PORT} 已被占用。"
        )
    web_server = ThreadingHTTPServer((WEB_HOST, WEB_PORT), WebHandler)
    web_server.daemon_threads = True
    web_thread = threading.Thread(
        target=web_server.serve_forever,
        name="python-web-server",
        daemon=True
    )
    web_thread.start()
    logger.info("Python Web 服务已启动：%s:%s", WEB_HOST, WEB_PORT)
    return web_server
# ==================== Web 服务停止 ====================
def stop_web_server():
    """停止内部 Python HTTP 服务。"""
    global web_server, web_thread
    if web_server is not None:
        try:
            web_server.shutdown()
            web_server.server_close()
        except Exception as exc:
            logger.warning("停止 Python Web 服务时发生异常：%s", exc)
        web_server = None
    if web_thread is not None and web_thread.is_alive():
        web_thread.join(timeout=5)
    web_thread = None
    logger.info("Python Web 服务已停止。")
# ==================== Caddy 启动 ====================
def start_caddy():
    """启动 Caddy 服务。"""
    global caddy_process
    caddy_bin = check_caddy_binary()
    check_caddyfile()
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
    except PermissionError as exc:
        raise RuntimeError(
            "系统禁止执行 Caddy 二进制文件。"
            "请检查容器是否限制执行外部二进制文件，"
            "或是否存在 noexec 文件系统限制。"
        ) from exc
    except OSError as exc:
        raise RuntimeError(f"Caddy 启动失败：{exc}") from exc
    logger.info("Caddy 已启动，PID：%s", caddy_process.pid)
    return caddy_process
# ==================== Caddy 日志监控 ====================
def monitor_caddy_output(process):
    """持续读取 Caddy 输出，避免管道缓冲区阻塞。"""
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
# ==================== Caddy 停止 ====================
def stop_caddy():
    """停止 Caddy 子进程。"""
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
# ==================== Caddy 进程监督 ====================
def supervise_caddy():
    """监控 Caddy 进程，异常退出时自动重启。"""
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
            start_caddy()
            threading.Thread(
                target=monitor_caddy_output,
                args=(caddy_process,),
                name="caddy-log-monitor",
                daemon=True
            ).start()
            restart_delay = 3
        except Exception as exc:
            logger.error("Caddy 重启失败：%s", exc)
            restart_delay = min(restart_delay * 2, max_restart_delay)
# ==================== 程序退出处理 ====================
def stop_all(signum=None, frame=None):
    """统一停止 Web 服务和 Caddy 子进程。"""
    if shutdown_event.is_set():
        return
    logger.info("收到退出信号，正在关闭服务...")
    shutdown_event.set()
    stop_web_server()
    stop_caddy()
    logger.info("服务已全部停止。")
# ==================== 信号注册 ====================
def register_signals():
    """注册容器终止信号。"""
    signal.signal(signal.SIGTERM, stop_all)
    signal.signal(signal.SIGINT, stop_all)
# ==================== 启动流程 ====================
def main():
    """程序主入口。"""
    global caddy_process
    try:
        logger.info("======================================")
        logger.info("AnyTLS 服务启动中...")
        logger.info("项目目录：%s", BASE_DIR)
        logger.info("数据目录：%s", DATA_DIR)
        logger.info("======================================")
        register_signals()
        # 读取外部监听端口
        listen_port = get_listen_port()
        # 检查运行参数
        ensure_password()
        ensure_host_config()
        # 检查端口冲突
        if listen_port == WEB_PORT:
            raise RuntimeError(
                "外部监听端口与 Python Web 内部端口相同，"
                "请调整 WEB_PORT。"
            )
        if check_local_port(WEB_PORT, WEB_HOST):
            raise RuntimeError(
                f"Python Web 端口 {WEB_HOST}:{WEB_PORT} 已被占用。"
            )
        # 生成 Caddy 配置
        generate_caddyfile(listen_port)
        # 生成服务端和客户端配置
        generate_configs(listen_port)
        # 验证 Caddy 配置
        validate_caddyfile()
        # 启动 Python Web 服务
        start_web_server()
        # 启动 Caddy
        start_caddy()
        # 启动日志读取线程
        threading.Thread(
            target=monitor_caddy_output,
            args=(caddy_process,),
            name="caddy-log-monitor",
            daemon=True
        ).start()
        logger.info("======================================")
        logger.info("AnyTLS 服务启动完成。")
        logger.info("外部监听地址：%s:%s", LISTEN_HOST, listen_port)
        logger.info("Python Web 地址：%s:%s", WEB_HOST, WEB_PORT)
        logger.info("Web 首页：/ ")
        logger.info("Python 页面：/py")
        logger.info("状态接口：/api/status")
        logger.info("Mihomo 配置：%s", MIHOMO_FILE)
        logger.info("======================================")
        # 监督 Caddy 进程
        supervise_caddy()
    except KeyboardInterrupt:
        logger.info("收到键盘中断。")
    except Exception as exc:
        logger.exception("程序启动或运行失败：%s", exc)
        raise
    finally:
        stop_all()
# ==================== 程序入口 ====================
if __name__ == "__main__":
    main()
