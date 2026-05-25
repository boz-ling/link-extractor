#!/usr/bin/env python3
"""
link-extractor.py — 网页链接提取 & 敏感信息扫描工具

版本: 1.0.0

用法:
    # 单个 URL
    link-extractor -u https://example.com
    link-extractor -u https://example.com -o report.txt --find all

    # 批量扫描（从文件读取 URL）
    link-extractor -f urls.txt -o summary.csv
    link-extractor -f urls.txt -o summary.csv --find email,aws_key
"""

__version__ = "1.0.0"

import argparse
import csv
import concurrent.futures
import os
import sys
import time
import requests
import re
from urllib.parse import urljoin, urlparse

# 可选进度条（没有 tqdm 也能正常跑）
try:
    from tqdm import tqdm
    HAS_TQDM = True
except ImportError:
    HAS_TQDM = False

# ──────────────────────────────────────────
# 敏感信息正则字典（可扩展）
# 用法: --find email,phone 或 --find all
# ──────────────────────────────────────────
SENSITIVE_PATTERNS = {
    "email": {
        "name": "📧 邮箱地址",
        "pattern": r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}',
    },
    "phone": {
        "name": "📞 手机号",
        "pattern": r'1[3-9]\d{9}',
    },
    "ip": {
        "name": "🌐 公网 IP",
        "pattern": r'\b(?:\d{1,3}\.){3}\d{1,3}\b',
    },
    "internal_ip": {
        "name": "🏠 内网 IP",
        "pattern": r'\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|127\.\d{1,3}\.\d{1,3}\.\d{1,3})\b',
    },
    "aws_key": {
        "name": "☁️ AWS Access Key",
        "pattern": r'AKIA[0-9A-Z]{16}',
    },
    "github_token": {
        "name": "🐙 GitHub Token",
        "pattern": r'gh[pousr]_[A-Za-z0-9_]{36,}',
    },
    "jwt": {
        "name": "🔑 JWT Token",
        "pattern": r'eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+',
    },
    "private_key": {
        "name": "🔐 私钥文件",
        "pattern": r'-----BEGIN (RSA |EC )?PRIVATE KEY-----',
    },
    "cloud_internal": {
        "name": "☁️ 云服务内网地址",
        "pattern": r'https?://[a-z0-9.-]*\.(internal|intranet|private|corp|amazonaws\.com|rds\.amazonaws\.com|s3\.amazonaws\.com)[a-z0-9./_-]*',
    },
}


def extract_sensitive_info(text, active_patterns):
    """
    在文本中搜索敏感信息
    参数:
        text: 要搜索的文本（HTML/JS/响应内容）
        active_patterns: list of pattern keys（如 ["email", "aws_key"]）
    返回:
        {"email": ["a@b.com", ...], "aws_key": ["AKIA...", ...]}
    """
    findings = {}
    for key in active_patterns:
        if key not in SENSITIVE_PATTERNS:
            continue
        info = SENSITIVE_PATTERNS[key]
        matches = re.findall(info["pattern"], text)
        if matches:
            # 去重并过滤掉过长或过短的结果
            unique = set()
            for m in matches:
                m = m.strip()
                if 3 < len(m) < 500:  # 过滤明显无效的结果
                    unique.add(m)
            if unique:
                findings[key] = sorted(unique)
    return findings


def print_sensitive_info(findings):
    """打印敏感信息扫描结果"""
    if not findings:
        return

    total = sum(len(v) for v in findings.values())
    print(f"\n🔍 敏感信息扫描 — 共发现 {total} 条")
    print(f"{'='*50}")

    for key in ["email", "phone", "internal_ip", "ip", "aws_key", "github_token",
                  "jwt", "private_key", "cloud_internal"]:
        if key in findings:
            info = SENSITIVE_PATTERNS[key]
            items = findings[key]
            print(f"\n  {info['name']} ({len(items)} 条):")
            # 最多显示 10 条，防止刷屏
            for item in items[:10]:
                print(f"    • {item}")
            if len(items) > 10:
                print(f"    ... 还有 {len(items) - 10} 条未显示")
    print()


# 最大响应体（超过此大小的不解析链接，防止内存溢出）
MAX_RESPONSE_SIZE = 10 * 1024 * 1024  # 10 MB


def fetch_url(url, timeout=10, max_retries=3, verbose=False):
    """
    发送 HTTP GET 请求（带自动重试 + 指数退避）
    返回: (response, attempts) 成功时 attempts 为实际尝试次数
          失败时返回 (None, attempts)
    """
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
    }

    for attempt in range(1, max_retries + 1):
        try:
            resp = requests.get(url, headers=headers, timeout=timeout, allow_redirects=True)

            # 5xx 错误也重试
            if 500 <= resp.status_code < 600 and attempt < max_retries:
                wait = 2 ** attempt  # 指数退避：2s, 4s, 8s
                if verbose:
                    print(f"    [!] 服务器错误 {resp.status_code}，{wait}s 后重试 ({attempt}/{max_retries})")
                time.sleep(wait)
                continue

            return resp, attempt

        except requests.exceptions.Timeout:
            if attempt < max_retries:
                wait = 2 ** attempt
                if verbose:
                    print(f"    [!] 超时，{wait}s 后重试 ({attempt}/{max_retries})")
                time.sleep(wait)
            else:
                print(f"    [!] 请求超时（已重试 {max_retries} 次）: {url}")

        except requests.exceptions.ConnectionError:
            if attempt < max_retries:
                wait = 2 ** attempt
                if verbose:
                    print(f"    [!] 连接失败，{wait}s 后重试 ({attempt}/{max_retries})")
                time.sleep(wait)
            else:
                print(f"    [!] 连接失败（已重试 {max_retries} 次）: {url}")

        except requests.exceptions.RequestException as e:
            print(f"    [!] 请求异常（不重试）: {e}")
            return None, attempt

    return None, max_retries


def print_basic_info(resp, url):
    """打印 URL 的基本响应信息"""
    print(f"\n{'='*50}")
    print(f"📌 目标 URL: {url}")
    print(f"{'='*50}")
    print(f"状态码:      {resp.status_code} {resp.reason}")
    print(f"内容类型:    {resp.headers.get('Content-Type', 'N/A')}")
    print(f"内容长度:    {len(resp.content):,} 字节")
    print(f"响应时间:    {resp.elapsed.total_seconds():.2f} 秒")
    print(f"编码:        {resp.encoding}")
    print(f"{'='*50}\n")


def extract_links(html, base_url):
    """
    从 HTML 中提取所有 <a href="..."> 链接
    返回: (full_links, internal_links, external_links)
    """
    # 用正则提取 href 属性值
    href_pattern = re.compile(r'href=[\'"]?([^\'" >]+)', re.IGNORECASE)  #提取<a href 里的网页连接
    raw_hrefs = href_pattern.findall(html)  #将它们所有的储存在一个列表里面

    # 去重 + 解析为完整 URL
    seen = set()
    links = []
    for href in raw_hrefs:
        # 跳过 javascript: / mailto: / tel: / #
        if href.startswith(('javascript:', 'mailto:', 'tel:', '#', 'data:')):
            continue

        full_url = urljoin(base_url, href)
        # 去掉锚点 (#fragment) 后再去重
        clean_url = urlparse(full_url)._replace(fragment='').geturl()

        if clean_url and clean_url not in seen:
            seen.add(clean_url)
            links.append(clean_url)

    # 区分内部 / 外部链接
    base_domain = urlparse(base_url).netloc
    internal = [url for url in links if urlparse(url).netloc == base_domain]
    external = [url for url in links if urlparse(url).netloc != base_domain]

    return links, internal, external


def print_links(links, internal, external):
    """打印提取到的链接"""
    print(f"📎 共提取到 {len(links)} 个链接")
    print(f"   ├─ 内部链接: {len(internal)} 个")
    print(f"   └─ 外部链接: {len(external)} 个\n")

    if internal:
        print(f"─── 内部链接 ───")
        for i, link in enumerate(internal, 1):
            print(f"  {i:>3}. {link}")

    if external:
        print(f"\n─── 外部链接 ───")
        for i, link in enumerate(external[:20], 1):  # 只显示前 20 个外部链接
            print(f"  {i:>3}. {link}")
        if len(external) > 20:
            print(f"  ... 还有 {len(external) - 20} 个外部链接未显示")


def save_to_file(links, internal, external, filename):
    """将结果保存到文件"""
    with open(filename, 'w', encoding='utf-8') as f:
        f.write(f"目标 URL 链接提取报告\n")
        f.write(f"{'='*50}\n")
        f.write(f"共 {len(links)} 个链接（内部 {len(internal)}，外部 {len(external)}）\n\n")

        f.write("内部链接:\n")
        for url in internal:
            f.write(f"  {url}\n")

        f.write("\n外部链接:\n")
        for url in external:
            f.write(f"  {url}\n")

    print(f"\n✅ 结果已保存到: {filename}")


def read_urls_from_file(filepath):
    """从文件读取 URL 列表（每行一个 URL，跳过空行和注释）"""
    urls = []
    with open(filepath, 'r', encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            # 跳过空行和 # 开头的注释行
            if line and not line.startswith('#'):
                # 自动补全协议头
                if not line.startswith(('http://', 'https://')):
                    line = 'https://' + line
                urls.append(line)
    return urls


def process_url(url, timeout, verbose, active_patterns=None):
    """
    处理单个 URL：请求 → 提取链接 → 敏感信息扫描 → 返回结果字典
    active_patterns: 敏感信息扫描模式列表，None 表示不扫描
    """
    result = {
        "url": url,
        "status": "失败",
        "status_code": "N/A",
        "content_type": "N/A",
        "size": 0,
        "response_time": 0,
        "total_links": 0,
        "internal_links": 0,
        "external_links": 0,
        "error": "",
        # 透传链接数据（供保存详细报告用，不写 CSV）
        "_links": [],
        "_internal": [],
        "_external": [],
        # 透传敏感信息（不写 CSV，只在详细报告展示）
        "_sensitive": {},
    }

    if verbose:
        print(f"  [{url}] 正在请求...")

    resp, attempts = fetch_url(url, timeout=timeout, verbose=verbose)

    if resp is None:
        result["error"] = f"请求失败（重试 {attempts} 次后放弃）"
        return result

    # 填写基础信息
    elapsed = resp.elapsed.total_seconds() if hasattr(resp, 'elapsed') else 0
    result["status"] = "成功"
    result["status_code"] = resp.status_code
    result["content_type"] = resp.headers.get('Content-Type', 'N/A')
    result["size"] = len(resp.content)
    result["response_time"] = round(elapsed, 2)

    # 检查响应体大小，过大就不解析了
    if result["size"] > MAX_RESPONSE_SIZE:
        result["error"] = f"响应体过大 ({result['size']:,} 字节)，跳过解析"
        return result

    # 安全解码响应文本（处理非 UTF-8 编码）
    try:
        html_text = resp.text
    except Exception:
        result["error"] = "无法解码响应内容（不支持的编码格式）"
        return result

    # 检查是否为空响应
    if not html_text or len(html_text.strip()) == 0:
        result["error"] = "响应内容为空"
        return result

    # 提取链接（只对 HTML 响应）
    if 'text/html' in resp.headers.get('Content-Type', ''):
        links, internal, external = extract_links(html_text, url)
        result["total_links"] = len(links)
        result["internal_links"] = len(internal)
        result["external_links"] = len(external)
        result["_links"] = links
        result["_internal"] = internal
        result["_external"] = external
    else:
        result["error"] = "非 HTML 响应，未提取链接"

    # 敏感信息扫描（同时扫 HTML + JS 源码）
    if active_patterns:
        result["_sensitive"] = extract_sensitive_info(html_text, active_patterns)
        result["sensitive_total"] = sum(len(v) for v in result["_sensitive"].values())
    else:
        result["sensitive_total"] = 0

    return result


def save_details(links, internal, external, url, filepath, sensitive=None):
    """将单个 URL 的详细结果（链接 + 敏感信息）保存到文件"""
    os.makedirs(os.path.dirname(filepath) or '.', exist_ok=True)
    with open(filepath, 'w', encoding='utf-8') as f:
        f.write(f"详细报告: {url}\n")
        f.write(f"{'='*60}\n\n")
        f.write(f"共 {len(links)} 个链接（内部 {len(internal)}，外部 {len(external)}）\n\n")

        if internal:
            f.write("── 内部链接 ──\n")
            for link in internal:
                f.write(f"  {link}\n")

        if external:
            f.write("\n── 外部链接 ──\n")
            for link in external:
                f.write(f"  {link}\n")

        # 敏感信息
        if sensitive:
            total = sum(len(v) for v in sensitive.values())
            f.write(f"\n\n── 敏感信息（共 {total} 条）──\n")
            for key in ["email", "phone", "internal_ip", "ip", "aws_key",
                        "github_token", "jwt", "private_key", "cloud_internal"]:
                if key in sensitive:
                    items = sensitive[key]
                    f.write(f"\n  [{SENSITIVE_PATTERNS[key]['name']}] {len(items)} 条:\n")
                    for item in items:
                        f.write(f"    {item}\n")


def save_batch_to_csv(results, filename):
    """将批量扫描结果保存为 CSV 文件"""
    with open(filename, 'w', encoding='utf-8-sig', newline='') as f:
        fieldnames = [
            "url", "status", "status_code", "content_type",
            "size", "response_time", "total_links",
            "internal_links", "external_links",
            "sensitive_total", "error"
        ]
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in results:
            writer.writerow(row)

    print(f"\n✅ 汇总报告已保存: {filename}")


def print_summary(results):
    """打印批量扫描的简要汇总"""
    total = len(results)
    success = sum(1 for r in results if r["status"] == "成功")
    failed = total - success
    total_links = sum(r["total_links"] for r in results)

    print(f"\n{'='*50}")
    print(f"📊 批量扫描完成")
    print(f"{'='*50}")
    print(f"  总 URL:    {total}")
    print(f"  成功:      {success}")
    print(f"  失败:      {failed}")
    print(f"  总链接数:  {total_links}")
    print(f"{'='*50}")

    # 打印每个 URL 的简要结果
    print(f"\n── 各 URL 结果 ──")
    print(f"{'URL':<50} {'状态':<8} {'状态码':<8} {'链接数':<8}")
    print(f"{'-'*74}")
    for r in results:
        url_short = r["url"][:48] + ".." if len(r["url"]) > 50 else r["url"]
        status_code = str(r["status_code"]) if r["status_code"] != "N/A" else "ERROR"
        links_count = str(r["total_links"]) if r["status"] == "成功" else "-"
        print(f"{url_short:<50} {r['status']:<8} {status_code:<8} {links_count:<8}")


def setup_argparse():
    """配置命令行参数解析器"""
    parser = argparse.ArgumentParser(
        description="🌐 link-extractor — 网页链接提取 & 批量分析工具",
        epilog="示例:\n"
               "  单 URL: python link-extractor.py -u https://example.com -o report.txt\n"
               "  批量:   python link-extractor.py -f urls.txt -o summary.csv --outdir ./details",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )

    # 添加参数
    parser.add_argument(
        "-u", "--url",
        help="单个目标 URL（与 -f 二选一）"
    )
    parser.add_argument(
        "-f", "--file",
        help="URL 列表文件路径（每行一个，与 -u 二选一）"
    )
    parser.add_argument(
        "-o", "--output",
        help="输出文件路径（单 URL 模式存文本，批量模式存 CSV）"
    )
    parser.add_argument(
        "--outdir",
        default="./reports",
        help="批量模式时，每个 URL 的详细报告保存目录（默认 ./reports）"
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=10,
        help="请求超时时间（秒，默认 10）"
    )
    parser.add_argument(
        "--max-workers",
        type=int,
        default=5,
        help="批量模式并发数（默认 5，调大更快但可能被目标封 IP）"
    )
    parser.add_argument(
        "--find",
        help="敏感信息扫描类型，逗号分隔（如 email,phone,aws_key），或 all 扫全部"
    )
    parser.add_argument(
        "-q", "--quiet",
        action="store_true",
        help="安静模式：只输出关键结果（脚本/自动化时使用）"
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="详细模式：打印更多调试信息"
    )
    parser.add_argument(
        "--version",
        action="store_true",
        help="显示版本号并退出"
    )

    return parser.parse_args()


def process_single(url, timeout, verbose, output_file, active_patterns=None, quiet=False):
    """处理单个 URL，输出到终端和文件"""
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url

    if verbose:
        print(f"[*] 超时时间: {timeout}s")

    if not quiet:
        print(f"[*] 正在请求: {url}")
    resp, attempts = fetch_url(url, timeout=timeout, verbose=verbose)

    if resp is None:
        print(f"[!] 请求失败（重试 {attempts} 次后放弃）")
        sys.exit(1)

    if not quiet:
        print_basic_info(resp, url)

    if verbose:
        print(f"[*] 返回头信息:")
        for key, value in resp.headers.items():
            print(f"    {key}: {value}")

    # 提取链接
    links, internal, external = extract_links(resp.text, url)
    if not quiet:
        print_links(links, internal, external)

    # 敏感信息扫描
    findings = {}
    if active_patterns:
        findings = extract_sensitive_info(resp.text, active_patterns)
        if not quiet:
            print_sensitive_info(findings)

    # 保存（如果指定了 -o）
    if output_file:
        save_to_file(links, internal, external, output_file)
        # 如果有敏感信息，追加到同一文件
        if findings:
            with open(output_file, 'a', encoding='utf-8') as f:
                total = sum(len(v) for v in findings.values())
                f.write(f"\n\n── 敏感信息扫描结果（共 {total} 条）──\n")
                for key in ["email", "phone", "internal_ip", "ip", "aws_key",
                            "github_token", "jwt", "private_key", "cloud_internal"]:
                    if key in findings:
                        items = findings[key]
                        f.write(f"\n[{SENSITIVE_PATTERNS[key]['name']}] {len(items)} 条:\n")
                        for item in items:
                            f.write(f"  {item}\n")


def process_batch(urls, timeout, verbose, detail_dir, output_file, max_workers, active_patterns=None, quiet=False):
    """并发批量处理多个 URL，显示进度条，输出 CSV 汇总"""
    total = len(urls)

    # 准备进度条（安静模式下不显示）
    if HAS_TQDM and not verbose and not quiet:
        pbar = tqdm(total=total, desc="扫描进度", unit="url")
    else:
        pbar = None

    results = []

    def handle_one(url):
        """单个 URL 处理函数（被线程池调用）"""
        result = process_url(url, timeout, verbose, active_patterns)
        return result

    # 并发执行
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(handle_one, url): url for url in urls}

        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            results.append(result)

            # 保存详细报告（包含链接 + 敏感信息）
            if result["status"] == "成功" and result["_links"]:
                safe_name = result["url"].replace('://', '_').replace('/', '_').replace('?', '_')[:60]
                detail_path = os.path.join(detail_dir, f"{safe_name}.txt")
                save_details(
                    result["_links"], result["_internal"], result["_external"],
                    result["url"], detail_path,
                    sensitive=result.get("_sensitive")
                )

            if pbar:
                pbar.update(1)

    if pbar:
        pbar.close()

    # 打印汇总（安静模式下跳过）
    if not quiet:
        print_summary(results)

    if active_patterns and not quiet:
        total_sensitive = sum(r.get("sensitive_total", 0) for r in results)
        print(f"  敏感信息:  {total_sensitive} 条")

    # 保存 CSV
    if output_file:
        # 去掉私有字段再保存
        clean_results = [{k: v for k, v in r.items() if not k.startswith('_')} for r in results]
        save_batch_to_csv(clean_results, output_file)


def main():
    args = setup_argparse()

    # --version 优先处理
    if args.version:
        print(f"link-extractor version {__version__}")
        sys.exit(0)

    quiet = args.quiet
    timeout = args.timeout
    verbose = args.verbose

    # 校验：-u 和 -f 必须提供一个
    if not args.url and not args.file:
        print("[!] 错误：必须提供 -u (单个 URL) 或 -f (URL 列表文件)")
        print("    link-extractor -u https://example.com")
        print("    link-extractor -f urls.txt")
        sys.exit(1)

    # 安静模式自动禁用详细模式
    if quiet and verbose:
        verbose = False

    # 解析 --find 参数
    active_patterns = None
    if args.find:
        if args.find.lower() == "all":
            active_patterns = list(SENSITIVE_PATTERNS.keys())
        else:
            active_patterns = [p.strip() for p in args.find.split(",")]
            unknown = [p for p in active_patterns if p not in SENSITIVE_PATTERNS]
            if unknown:
                print(f"[!] 未知的扫描类型: {', '.join(unknown)}")
                print(f"    可选: {', '.join(SENSITIVE_PATTERNS.keys())} 或 all")
                sys.exit(1)

    # ──────────── 模式 A：单个 URL ────────────
    if args.url:
        process_single(args.url, timeout, verbose, args.output, active_patterns, quiet)

    # ──────────── 模式 B：批量扫描 ────────────
    else:
        urls = read_urls_from_file(args.file)

        if not urls:
            print("[!] URL 列表为空")
            sys.exit(1)

        if not quiet:
            print(f"[*] 从 {args.file} 读取到 {len(urls)} 个 URL")
        if verbose:
            print(f"[*] 并发数: {args.max_workers}")
            if active_patterns:
                print(f"[*] 敏感信息扫描: {', '.join(active_patterns)}")
            print()

        process_batch(urls, timeout, verbose, args.outdir, args.output, args.max_workers, active_patterns, quiet)

        if urls and not quiet:
            print(f"\n📁 详细报告保存在: {args.outdir}/")


if __name__ == "__main__":
    main()
