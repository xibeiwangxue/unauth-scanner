#!/usr/bin/env python3
"""
Unauth-Scan - 未授权访问扫描器
输入域名 + 路径列表，自动检测可未授权访问的 API 接口
"""

import argparse
import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urljoin

import requests
import ssl
from requests.adapters import HTTPAdapter
from requests.exceptions import RequestException
from urllib3.util.ssl_ import create_urllib3_context

# 禁用 SSL 警告
requests.packages.urllib3.disable_warnings()


class SSLAdapter(HTTPAdapter):
    """修复 Python SSL 兼容问题"""
    def init_poolmanager(self, *args, **kwargs):
        ctx = create_urllib3_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_ciphers('DEFAULT@SECLEVEL=1')
        kwargs['ssl_context'] = ctx
        return super().init_poolmanager(*args, **kwargs)

# ============================================================
# 配置
# ============================================================
DEFAULT_TIMEOUT = 10
DEFAULT_THREADS = 20
DEFAULT_METHODS = ["GET", "POST"]

# 响应特征：命中这些关键词大概率是未授权
LEAK_KEYWORDS = [
    "password", "passwd", "token", "secret", "apikey", "api_key",
    "access_token", "refresh_token", "authorization", "credential",
    "database", "mysql", "postgres", "mongodb", "redis",
    "private_key", "ssh_key", "aws_key", "ak_",
    "phone", "mobile", "id_card", "身份证", "手机号",
    "email", "邮箱", "address", "地址",
    "user_list", "userList", "admin", "root",
    "success", "data", "result", "list", "items",
]

# 响应特征：命中这些关键词大概率是需要认证的
AUTH_REQUIRED_KEYWORDS = [
    "login", "signin", "sign_in", "unauthorized", "未授权",
    "forbidden", "禁止访问", "token expired", "token无效",
    "authentication", "认证", "权限不足", "access denied",
    "please login", "请登录", "401", "403",
]


class ScanResult:
    """单条扫描结果"""
    def __init__(self, url, method, status, length, risk, title, body_preview):
        self.url = url
        self.method = method
        self.status = status
        self.length = length
        self.risk = risk
        self.title = title
        self.body_preview = body_preview

    def to_dict(self):
        return {
            "url": self.url,
            "method": self.method,
            "status": self.status,
            "length": self.length,
            "risk": self.risk,
            "title": self.title,
            "body_preview": self.body_preview,
        }


def extract_title(html):
    """从 HTML 中提取 title"""
    import re
    m = re.search(r"<title[^>]*>(.*?)</title>", html, re.IGNORECASE | re.DOTALL)
    return m.group(1).strip()[:100] if m else ""


def classify_risk(url, method, status, body, length, baseline_status=None):
    """
    判断风险等级
    - HIGH:   200 响应 + 包含敏感关键词
    - MEDIUM: 200 响应 + 非登录页 + 有内容
    - LOW:    200 响应但可能是公开页面
    - NONE:   401/403/302 等，需要认证
    """
    body_lower = body.lower()

    # 明确需要认证
    if status in (401, 403):
        return "NONE"
    if status in (301, 302, 303, 307, 308):
        # 检查是否跳转到登录页
        return "NONE"
    if any(kw in body_lower for kw in AUTH_REQUIRED_KEYWORDS):
        return "NONE"

    # 200 响应
    if status == 200:
        # 空响应或极短响应
        if length < 10:
            return "LOW"

        # 包含敏感关键词
        leak_hits = [kw for kw in LEAK_KEYWORDS if kw in body_lower]
        if len(leak_hits) >= 2:
            return "HIGH"
        if len(leak_hits) == 1:
            return "MEDIUM"

        # 有内容但没有明显敏感信息
        if length > 100:
            return "LOW"

    return "LOW"


def scan_one(session, base_url, path, method, timeout, headers, cookies, baseline_status=None):
    """扫描单个路径"""
    url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
    try:
        if method == "GET":
            resp = session.get(url, timeout=timeout, verify=False, allow_redirects=False, headers=headers, cookies=cookies)
        elif method == "POST":
            resp = session.post(url, timeout=timeout, verify=False, allow_redirects=False, headers=headers, cookies=cookies)
        elif method == "PUT":
            resp = session.put(url, timeout=timeout, verify=False, allow_redirects=False, headers=headers, cookies=cookies)
        elif method == "DELETE":
            resp = session.delete(url, timeout=timeout, verify=False, allow_redirects=False, headers=headers, cookies=cookies)
        else:
            return None

        body = resp.text[:5000]  # 只取前 5k 用于分析
        length = len(resp.content)
        title = extract_title(body) if "text/html" in resp.headers.get("content-type", "") else ""
        risk = classify_risk(url, method, resp.status_code, body, length, baseline_status)
        body_preview = body[:200].replace("\n", " ").replace("\r", "")

        return ScanResult(url, method, resp.status_code, length, risk, title, body_preview)

    except RequestException as e:
        return ScanResult(url, method, 0, 0, "ERROR", "", str(e)[:100])
    except Exception as e:
        return ScanResult(url, method, 0, 0, "ERROR", "", str(e)[:100])


def get_baseline(session, base_url, timeout, headers, cookies):
    """获取基线响应：请求一个不存在的路径，看默认返回什么状态码"""
    try:
        url = base_url.rstrip("/") + "/nonexistent_path_baseline_12345"
        resp = session.get(url, timeout=timeout, verify=False, allow_redirects=False, headers=headers, cookies=cookies)
        return resp.status_code
    except:
        return 404


def load_paths(args):
    """从参数、文件或 stdin 加载路径列表"""
    paths = []

    if args.paths:
        paths.extend(args.paths)

    if args.file:
        with open(args.file) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    paths.append(line)

    if not sys.stdin.isatty():
        for line in sys.stdin:
            line = line.strip()
            if line and not line.startswith("#"):
                paths.append(line)

    # 去重保序
    seen = set()
    unique = []
    for p in paths:
        if p not in seen:
            seen.add(p)
            unique.append(p)

    return unique


def print_banner():
    banner = r"""
  _   _                      ____                  
 | | | |_ __  ___  ___  _ __/ ___|  ___ __ _ _ __  
 | | | | '_ \/ __|/ _ \| '__\___ \ / __/ _` | '_ \ 
 | |_| | | | \__ \ (_) | |   ___) | (_| (_| | | | |
  \___/|_| |_|___/\___/|_|  |____/ \___\__,_|_| |_|
                                                    
  未授权访问扫描器 | Unauth Access Scanner
"""
    print(banner)


def print_result(result, color=True):
    """打印单条结果"""
    risk_colors = {
        "HIGH": "\033[91m",    # 红
        "MEDIUM": "\033[93m",  # 黄
        "LOW": "\033[94m",     # 蓝
        "NONE": "\033[90m",    # 灰
        "ERROR": "\033[90m",   # 灰
    }
    reset = "\033[0m" if color else ""

    if result.risk == "NONE" and not color:
        return  # 非彩色模式下不显示无风险的

    c = risk_colors.get(result.risk, "") if color else ""
    status_str = f"{result.status}" if result.status else "ERR"
    risk_tag = f"[{result.risk}]"

    print(f"  {c}{risk_tag:8s}{reset} {status_str:4s} {result.length:>7d}B  {result.method:5s} {result.url}")

    if result.risk in ("HIGH", "MEDIUM") and result.title:
        print(f"           Title: {result.title}")


def main():
    parser = argparse.ArgumentParser(
        description="Unauth-Scan: 未授权访问扫描器",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  # 从文件读取路径
  unauth_scan.py -u https://example.com -f paths.txt

  # 从 stdin 读取（配合 JS 提取工具）
  cat js_paths.txt | unauth_scan.py -u https://example.com

  # 指定方法和线程
  unauth_scan.py -u https://example.com -f paths.txt -m GET POST -t 50

  # 带自定义 Header
  unauth_scan.py -u https://example.com -f paths.txt -H "X-Token: abc123"

  # 输出 JSON
  unauth_scan.py -u https://example.com -f paths.txt -o result.json
        """
    )

    parser.add_argument("-u", "--url", required=True, help="目标 URL (如 https://example.com)")
    parser.add_argument("-f", "--file", help="路径列表文件")
    parser.add_argument("-p", "--paths", nargs="+", help="直接指定路径")
    parser.add_argument("-m", "--methods", nargs="+", default=DEFAULT_METHODS, help="请求方法 (默认 GET POST)")
    parser.add_argument("-t", "--threads", type=int, default=DEFAULT_THREADS, help=f"并发线程数 (默认 {DEFAULT_THREADS})")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help=f"请求超时秒数 (默认 {DEFAULT_TIMEOUT})")
    parser.add_argument("-H", "--header", action="append", help="自定义 Header (可多次指定)")
    parser.add_argument("-C", "--cookie", help="Cookie 字符串")
    parser.add_argument("-o", "--output", help="输出 JSON 文件")
    parser.add_argument("--no-color", action="store_true", help="关闭彩色输出")
    parser.add_argument("--show-all", action="store_true", help="显示所有结果（包括 NONE）")
    parser.add_argument("-q", "--quiet", action="store_true", help="安静模式，只输出结果")

    args = parser.parse_args()

    if not args.quiet:
        print_banner()

    # 加载路径
    paths = load_paths(args)
    if not paths:
        print("[!] 未提供任何路径，请通过 -f 文件、-p 参数或 stdin 输入")
        sys.exit(1)

    # 解析自定义 Header
    headers = {"User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"}
    if args.header:
        for h in args.header:
            k, _, v = h.partition(":")
            headers[k.strip()] = v.strip()

    # 解析 Cookie
    cookies = {}
    if args.cookie:
        for item in args.cookie.split(";"):
            k, _, v = item.strip().partition("=")
            if k:
                cookies[k.strip()] = v.strip()

    base_url = args.url.rstrip("/")

    if not args.quiet:
        print(f"  目标: {base_url}")
        print(f"  路径: {len(paths)} 条")
        print(f"  方法: {', '.join(args.methods)}")
        print(f"  线程: {args.threads}")
        print(f"  超时: {args.timeout}s")
        print()

    # 创建 session（使用 SSL 适配器解决兼容问题）
    session = requests.Session()
    session.mount('https://', SSLAdapter())

    # 获取基线
    if not args.quiet:
        print("[*] 获取基线响应...")
    baseline_status = get_baseline(session, base_url, args.timeout, headers, cookies)
    if not args.quiet:
        print(f"    基线状态码: {baseline_status}")
        print()

    # 构建任务列表
    tasks = []
    for path in paths:
        for method in args.methods:
            tasks.append((path, method))

    total = len(tasks)
    completed = 0
    results = []

    if not args.quiet:
        print(f"[*] 开始扫描 ({total} 个任务)...")
        print()

    # 多线程扫描
    with ThreadPoolExecutor(max_workers=args.threads) as executor:
        future_map = {}
        for path, method in tasks:
            f = executor.submit(scan_one, session, base_url, path, method, args.timeout, headers, cookies, baseline_status)
            future_map[f] = (path, method)

        for future in as_completed(future_map):
            completed += 1
            result = future.result()
            results.append(result)

            if result:
                show = args.show_all or result.risk not in ("NONE",)
                if show:
                    print_result(result, color=not args.no_color)

    # 统计
    high = sum(1 for r in results if r.risk == "HIGH")
    medium = sum(1 for r in results if r.risk == "MEDIUM")
    low = sum(1 for r in results if r.risk == "LOW")
    none_count = sum(1 for r in results if r.risk == "NONE")
    error = sum(1 for r in results if r.risk == "ERROR")

    print()
    print("=" * 60)
    print(f"  扫描完成 | 共 {total} 个任务")
    print(f"  🔴 HIGH: {high}  🟡 MEDIUM: {medium}  🔵 LOW: {low}  ⚪ NONE: {none_count}  ❌ ERROR: {error}")
    print("=" * 60)

    # 输出 JSON
    if args.output:
        output_data = {
            "target": base_url,
            "total": total,
            "results": [r.to_dict() for r in results],
            "summary": {
                "high": high,
                "medium": medium,
                "low": low,
                "none": none_count,
                "error": error,
            }
        }
        with open(args.output, "w") as f:
            json.dump(output_data, f, indent=2, ensure_ascii=False)
        print(f"\n  结果已保存到: {args.output}")


if __name__ == "__main__":
    main()
