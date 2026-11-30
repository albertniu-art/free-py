
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
AnyTLS Container Manager
适用：Koyeb / Pterodactyl / Linux 容器
不需要 Root、systemd、apt、pip。
"""
import os
import sys
import re
import io
import json
import time
import stat
import socket
import signal
import secrets
import zipfile
import logging
import platform
import subprocess
import urllib.request
from pathlib import Path
from datetime import datetime

# ============================================================
# 0. 用户配置区：所有需要修改的参数集中在这里
# ============================================================

# ---------- 连接模式 ----------
# ip：纯 IP 模式
# domain：域名 + SNI 模式
ANYTLS_MODE = "ip"

# ---------- 服务器地址 ----------
# 留空：自动获取公网 IP
# 也可以填写公网 IP 或域名
SERVER_HOST = ""

# ---------- 端口配置 ----------
# 优先级：ANYTLS_PORT > SERVER_PORT > PORT > 自动分配
# 留空：自动获取可用端口
ANYTLS_PORT = ""

# ---------- 密码配置 ----------
# 留空：自动生成随机密码
PASSWORD = "03e179bff5424bfc90cb456edbb92c11"

# ---------- 域名与 SNI ----------
# 仅 domain 模式需要填写
SNI = ""

# ---------- 服务监听 ----------
LISTEN_HOST = "0.0.0.0"

# ---------- 进程管理 ----------
RESTART_DELAY = 5
MAX_RESTART_DELAY = 60

# ---------- 网络测试 ----------
GITHUB_API = "https://api.github.com/repos/anytls/anytls-go/releases/latest"
PUBLIC_IP_URL = "https://api.ipify.org"
USER_AGENT = "AnyTLS-Container-Manager/2.1"
HTTP_TIMEOUT = 15
DOWNLOAD_TIMEOUT = 180

# ---------- Mihomo 配置 ----------
MIHOMO_NODE_NAME = "AnyTLS-Container"
MIHOMO_UDP = True
MIHOMO_SKIP_CERT_VERIFY = True

# ============================================================
# 1. 内部配置区：自动生成，无需修改
# ============================================================

BASE_DIR = Path(__file__).resolve().parent
BIN_DIR = BASE_DIR / ".local" / "bin"
DATA_DIR = BASE_DIR / "anytls"

BINARY = BIN_DIR / "anytls-server"
LOG_FILE = DATA_DIR / "anytls.log"
CONFIG_FILE = DATA_DIR / "config.json"
MIHOMO_FILE = DATA_DIR / "mihomo.yaml"

# 环境变量覆盖头部配置
ANYTLS_MODE = os.getenv("ANYTLS_MODE", ANYTLS_MODE).strip().lower()
SERVER_HOST = os.getenv("ANYTLS_SERVER", SERVER_HOST).strip()
SNI = os.getenv("ANYTLS_SNI", SNI).strip()
# 环境变量有密码时优先使用，否则使用上面配置的 PASSWORD
PASSWORD = os.getenv("ANYTLS_PASSWORD", "").strip() or PASSWORD.strip()
# 只有两者都为空时才自动生成
if not PASSWORD:
    PASSWORD = secrets.token_urlsafe(24)
    print("未配置密码，已自动生成随机密码")

# 端口环境变量优先级
PORT_VARIABLES = ("ANYTLS_PORT", "SERVER_PORT", "PORT")

# ============================================================
# 2. 初始化目录和日志
# ============================================================
for directory in (BIN_DIR, DATA_DIR):
    directory.mkdir(parents=True, exist_ok=True)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler(LOG_FILE, encoding="utf-8")
    ]
)
logger = logging.getLogger("AnyTLS")
shutdown_requested = False
current_process = None
# ============================================================
# 3. 系统架构检测
# ============================================================
def detect_arch():
    """检测 Linux 系统及 CPU 架构。"""
    if platform.system().lower() != "linux":
        raise RuntimeError("当前脚本仅支持 Linux")
    machine = platform.machine().lower()
    mapping = {
        "x86_64": "amd64",
        "amd64": "amd64",
        "aarch64": "arm64",
        "arm64": "arm64"
    }
    arch = mapping.get(machine)
    if not arch:
        raise RuntimeError(f"不支持的 CPU 架构：{machine}")
    logger.info("系统架构：Linux %s", arch)
    return arch
# ============================================================
# 4. 检查 ELF 文件架构
# ============================================================
def valid_binary(path, arch):
    """检查二进制文件是否为当前架构的 Linux ELF。"""
    try:
        with open(path, "rb") as file:
            header = file.read(20)
        if len(header) < 20 or header[:4] != b"\x7fELF":
            return False
        if header[5] not in (1, 2):
            return False
        machine = int.from_bytes(header[18:20], "little" if header[5] == 1 else "big")
        expected = {"amd64": 62, "arm64": 183}
        return machine == expected[arch]
    except (OSError, ValueError):
        return False
# ============================================================
# 5. HTTP 请求
# ============================================================
def http_get(url, timeout=30):
    """使用 Python 标准库请求 GitHub。"""
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/vnd.github+json"
        }
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read()
# ============================================================
# 6. 获取官方最新 Release
# ============================================================
def get_release(arch):
    """从 GitHub Release API 查找当前架构对应的官方压缩包。"""
    logger.info("正在检查 AnyTLS 官方最新版本...")
    data = json.loads(http_get(GITHUB_API).decode("utf-8"))
    if data.get("draft") or data.get("prerelease"):
        raise RuntimeError("GitHub 返回的版本不是正式 Release")
    tag = data.get("tag_name", "")
    version = tag.lstrip("v")
    expected_name = f"anytls_{version}_linux_{arch}.zip"
    for asset in data.get("assets", []):
        if asset.get("name") == expected_name:
            url = asset.get("browser_download_url")
            if url:
                logger.info("发现官方版本：%s", tag)
                return tag, expected_name, url
    available = [a.get("name", "") for a in data.get("assets", [])]
    raise RuntimeError(
        f"没有找到对应安装包：{expected_name}；当前资产：{available}"
    )
# ============================================================
# 7. 检查已有程序
# ============================================================
def check_binary(arch):
    """检查当前用户目录是否存在可复用的 AnyTLS 二进制。"""
    if not BINARY.is_file():
        return False
    if not valid_binary(BINARY, arch):
        logger.warning("已有二进制文件无效或架构不匹配，重新下载")
        BINARY.unlink(missing_ok=True)
        return False
    BINARY.chmod(BINARY.stat().st_mode | stat.S_IXUSR)
    logger.info("复用已有二进制：%s", BINARY)
    return True
# ============================================================
# 8. 下载并安装
# ============================================================
def install_anytls(arch):
    """下载官方 Release，并安全替换本地二进制文件。"""
    tag, asset_name, download_url = get_release(arch)
    logger.info("开始下载：%s", asset_name)
    archive_data = http_get(download_url, timeout=180)
    temp_binary = BIN_DIR / "anytls-server.tmp"
    try:
        with zipfile.ZipFile(io.BytesIO(archive_data)) as archive:
            member = next(
                (name for name in archive.namelist()
                 if Path(name).name == "anytls-server"),
                None
            )
            if not member:
                raise RuntimeError("官方压缩包中没有 anytls-server")
            binary_data = archive.read(member)
        with temp_binary.open("wb") as file:
            file.write(binary_data)
        if not valid_binary(temp_binary, arch):
            raise RuntimeError("下载文件不是当前架构的有效 ELF 程序")
        temp_binary.chmod(0o700)
        temp_binary.replace(BINARY)
        logger.info("AnyTLS %s 安装成功", tag)
    finally:
        temp_binary.unlink(missing_ok=True)
# ============================================================
# 9. 确保二进制已安装
# ============================================================
def ensure_binary(arch):
    """已有可用程序则复用，否则自动下载。"""
    if check_binary(arch):
        return
    install_anytls(arch)
# ============================================================
# 10. 自动获取端口
# ============================================================
def get_available_port():
    """按环境变量优先级获取端口；没有配置时申请临时空闲端口。"""
    for name in PORT_VARIABLES:
        value = os.getenv(name, "").strip()
        if value:
            try:
                port = int(value)
            except ValueError:
                raise RuntimeError(f"{name} 不是有效端口：{value}")
            if not 1 <= port <= 65535:
                raise RuntimeError(f"{name} 超出端口范围：{port}")
            logger.info("使用环境变量 %s：%s", name, port)
            return port
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((LISTEN_HOST, 0))
        port = sock.getsockname()[1]
    logger.info("没有配置端口，自动分配：%s", port)
    logger.warning("随机端口不一定被云平台映射到公网")
    return port
# ============================================================
# 11. 端口占用检查
# ============================================================
def check_port(port):
    """检查 TCP 端口是否可以绑定，不结束其他程序。"""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind((LISTEN_HOST, port))
        except OSError as exc:
            raise RuntimeError(f"TCP 端口 {port} 已被占用或无法绑定：{exc}")
    logger.info("TCP 端口 %s 检查通过", port)
# ============================================================
# 12. 检查连接模式
# ============================================================
def validate_mode():
    """检查 IP 模式或域名 SNI 模式。"""
    global SERVER_HOST
    if ANYTLS_MODE not in ("ip", "domain"):
        raise RuntimeError("ANYTLS_MODE 只能是 ip 或 domain")
    if ANYTLS_MODE == "domain" and not SNI:
        raise RuntimeError("域名模式必须配置 ANYTLS_SNI")
    if not SERVER_HOST:
        logger.warning("没有配置 ANYTLS_SERVER，尝试获取公网 IP")
        try:
            SERVER_HOST = http_get("https://api.ipify.org", timeout=10).decode().strip()
        except Exception:
            SERVER_HOST = "YOUR_SERVER_IP"
            logger.warning("无法自动获取公网 IP，请手动配置 ANYTLS_SERVER")
    if ANYTLS_MODE == "ip":
        logger.info("连接模式：纯 IP / 不指定 SNI")
    else:
        logger.info("连接模式：域名 / SNI：%s", SNI)
    logger.warning("官方参考服务端使用临时 TLS 证书，客户端需要跳过证书验证")
# ============================================================
# 13. 生成服务端配置
# ============================================================
def generate_config(port):
    """保存服务端运行参数，不保存证书私钥。"""
    config = {
        "listen": LISTEN_HOST,
        "port": port,
        "password": PASSWORD,
        "mode": ANYTLS_MODE,
        "server": SERVER_HOST,
        "sni": SNI if ANYTLS_MODE == "domain" else "",
        "created_at": datetime.now().isoformat()
    }
    with CONFIG_FILE.open("w", encoding="utf-8") as file:
        json.dump(config, file, ensure_ascii=False, indent=2)
    CONFIG_FILE.chmod(0o600)
    logger.info("服务端配置已保存：%s", CONFIG_FILE)
# ============================================================
# 14. 生成 Mihomo / Clash Verge 配置
# ============================================================
def generate_mihomo(port):
    """根据连接模式生成客户端节点 YAML。"""
    def yaml_string(value):
        return json.dumps(str(value), ensure_ascii=False)
    lines = [
        "proxies:",
        '  - name: "AnyTLS-Container"',
        "    type: anytls",
        f"    server: {yaml_string(SERVER_HOST)}",
        f"    port: {port}",
        f"    password: {yaml_string(PASSWORD)}"
    ]
    if ANYTLS_MODE == "domain":
        lines.append(f"    sni: {yaml_string(SNI)}")
    lines.extend([
        "    udp: true",
        "    skip-cert-verify: true"
    ])
    with MIHOMO_FILE.open("w", encoding="utf-8") as file:
        file.write("\n".join(lines) + "\n")
    MIHOMO_FILE.chmod(0o600)
    logger.info("Mihomo 配置已生成：%s", MIHOMO_FILE)
# ============================================================
# 15. 启动服务
# ============================================================
def start_server(port):
    """通过 subprocess 启动 AnyTLS 官方服务端。"""
    command = [
        str(BINARY),
        "-l", f"{LISTEN_HOST}:{port}",
        "-p", PASSWORD
    ]
    logger.info("正在启动 AnyTLS：%s:%s", LISTEN_HOST, port)
    with LOG_FILE.open("a", encoding="utf-8") as log:
        process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
            cwd=str(DATA_DIR),
            close_fds=True
        )
    time.sleep(2)
    if process.poll() is not None:
        raise RuntimeError(f"AnyTLS 启动失败，退出码：{process.returncode}")
    logger.info("AnyTLS 启动成功，PID：%s", process.pid)
    return process
# ============================================================
# 16. 进程停止
# ============================================================
def stop_process(process):
    """优雅停止子进程，超时后再强制结束。"""
    if process is None or process.poll() is not None:
        return
    logger.info("正在停止 AnyTLS...")
    process.terminate()
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        logger.warning("停止超时，执行强制结束")
        process.kill()
        process.wait()
# ============================================================
# 17. 系统退出信号
# ============================================================
def signal_handler(signum, frame):
    """接收容器 SIGTERM / SIGINT 退出信号。"""
    global shutdown_requested
    logger.warning("收到退出信号：%s", signum)
    shutdown_requested = True
# ============================================================
# 18. 进程监控与自动重启
# ============================================================
def supervisor(port):
    """监控 AnyTLS 进程，异常退出后采用递增等待时间重启。"""
    global current_process
    delay = RESTART_DELAY
    while not shutdown_requested:
        try:
            check_port(port)
            current_process = start_server(port)
            delay = RESTART_DELAY
            while not shutdown_requested:
                code = current_process.poll()
                if code is not None:
                    logger.error("AnyTLS 异常退出，退出码：%s", code)
                    break
                time.sleep(2)
        except Exception:
            logger.exception("服务运行异常")
        finally:
            stop_process(current_process)
            current_process = None
        if shutdown_requested:
            break
        logger.warning("%s 秒后重新启动", delay)
        end_time = time.monotonic() + delay
        while not shutdown_requested and time.monotonic() < end_time:
            time.sleep(min(1, max(0, end_time - time.monotonic())))
        delay = min(delay * 2, MAX_RESTART_DELAY)
    logger.info("AnyTLS Manager 已退出")
# ============================================================
# 19. 输出连接信息
# ============================================================
def print_info(port):
    """输出节点信息和生成文件位置。"""
    print("\n" + "=" * 55)
    print("             AnyTLS Container Manager")
    print("=" * 55)
    print(f"连接模式：{ANYTLS_MODE}")
    print(f"服务器：{SERVER_HOST}")
    print(f"监听地址：{LISTEN_HOST}")
    print(f"TCP 端口：{port}")
    print(f"密码：{PASSWORD}")
    print(f"SNI：{SNI if ANYTLS_MODE == 'domain' else '不指定'}")
    print("-" * 55)
    print(f"Mihomo 配置：{MIHOMO_FILE}")

    print(f"服务端配置：{CONFIG_FILE}")
    print(f"运行日志：{LOG_FILE}")
    print("=" * 55)
    if SERVER_HOST == "YOUR_SERVER_IP":
        print("[警告] 请设置 ANYTLS_SERVER 为公网 IP 或域名")
    print("[提醒] 云平台必须映射对应 TCP 端口")
    print("[提醒] 当前官方服务端使用临时证书，客户端跳过证书验证")
    print("[提醒] 自动分配端口不保证公网端口映射")
    print()
# ============================================================
# 20. 主程序
# ============================================================
def main():
    """初始化环境、安装程序、生成配置并启动进程监控。"""
    global current_process
    signal.signal(signal.SIGTERM, signal_handler)
    signal.signal(signal.SIGINT, signal_handler)
    logger.info("=" * 55)
    logger.info("AnyTLS Container Manager 启动")
    logger.info("Python：%s", sys.version.split()[0])
    logger.info("工作目录：%s", BASE_DIR)
    try:
        arch = detect_arch()
        validate_mode()
        port = get_available_port()
        ensure_binary(arch)
        check_port(port)
        generate_config(port)
        generate_mihomo(port)
        print_info(port)
        supervisor(port)
    except KeyboardInterrupt:
        logger.warning("收到键盘中断")
    except Exception:
        logger.exception("程序启动失败")
        sys.exit(1)
    finally:
        stop_process(current_process)
if __name__ == "__main__":
    main()
