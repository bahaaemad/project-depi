#!/usr/bin/env python3
import argparse
import sys
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

CYAN = "\033[96m"
RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RESET = "\033[0m"

banner = r"""
██╗   ██╗██╗   ██╗██╗     ███╗   ██╗██╗███╗   ██╗███████╗██╗ ██████╗ ██╗  ██╗████████╗
██║   ██║██║   ██║██║     ████╗  ██║██║████╗  ██║██╔════╝██║██╔════╝ ██║  ██║╚══██╔══╝
██║   ██║██║   ██║██║     ██╔██╗ ██║██║██╔██╗ ██║███████╗██║██║  ███╗███████║   ██║
╚██╗ ██╔╝██║   ██║██║     ██║╚██╗██║██║██╔██╗██║╚════██║██║██║   ██║██╔══██║   ██║
 ╚████╔╝ ╚██████╔╝███████╗██║ ╚████║██║██║╚████║███████║██║╚██████╔╝██║  ██║   ██║
  ╚═══╝   ╚═════╝ ╚══════╝╚═╝  ╚═══╝╚═╝╚═╝ ╚═══╝╚══════╝╚═╝ ╚═════╝ ╚═╝  ╚═╝   ╚═╝
"""

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from core.crawler import SiteCrawler
from core.fingerprinter import Fingerprinter
from core.reporter import PdfReporter
from core.requester import HttpRequester
from core.sqli_scanner import SqliScanner
from core.xss_scanner import XssScanner


def parse_kv_list(items):
    parsed = {}
    if not items:
        return parsed
    for item in items:
        if ":" in item:
            k, v = item.split(":", 1)
            parsed[k.strip()] = v.strip()
        elif "=" in item:
            k, v = item.split("=", 1)
            parsed[k.strip()] = v.strip()
    return parsed


def load_payloads(file_path, fallback):
    path = Path(file_path)
    if not path.is_absolute() and not path.exists():
        candidate = BASE_DIR / file_path
        if candidate.exists():
            path = candidate
    if path.exists():
        lines = [line.strip() for line in path.read_text(encoding="utf-8").splitlines()]
        return [line for line in lines if line and not line.startswith("#")]
    return fallback


def render_bar(current, total, label):
    total = max(total, 1)
    pct = min(100, int((current / total) * 100))
    filled = int(pct / 5)
    bar = "#" * filled + "-" * (20 - filled)
    line = f"\r[{bar}] {pct:3d}% ({current}/{total}) | {label:<40}"
    sys.stdout.write(line)
    sys.stdout.flush()


def count_total_checks(pages, forms, xss_count, sqli_count):
    total_params = 0
    for p in pages:
        total_params += len(parse_qsl(urlsplit(p).query, keep_blank_values=True))
    for f in forms:
        total_params += len(f.get("inputs", {}))
    return total_params * (xss_count + sqli_count)


def main():
    print(f"{CYAN}{banner}{RESET}")

    parser = argparse.ArgumentParser(prog="vulninsight", description="VulnInsight - Clean English CLI Web Vulnerability & Framework Scanner (PDF Output)")
    parser.add_argument("-u", "--url", required=True, help="Target URL")
    parser.add_argument("-m", "--method", default="GET", choices=["GET", "POST"], help="HTTP method (default: GET)")
    parser.add_argument("-H", "--header", action="append", help="Custom header 'Key: Value'")
    parser.add_argument("-c", "--cookie", action="append", help="Cookie 'name=value'")
    parser.add_argument("-t", "--threads", type=int, default=10, help="Worker threads (default: 10)")
    parser.add_argument("--max-pages", type=int, default=12, help="Max pages to crawl (default: 12)")
    parser.add_argument("--depth", type=int, default=2, help="Max crawl depth (default: 2)")
    parser.add_argument("--xss-payloads", default=str(BASE_DIR / "payloads" / "xss.txt"), help="XSS payloads file")
    parser.add_argument("--sqli-payloads", default=str(BASE_DIR / "payloads" / "sqli.txt"), help="SQLi payloads file")
    parser.add_argument("-o", "--output", default="reports/report.pdf", help="PDF report path (default: reports/report.pdf)")
    parser.add_argument("--timeout", type=int, default=5, help="Timeout in seconds (default: 5)")

    args = parser.parse_args()

    headers = parse_kv_list(args.header)
    cookies = parse_kv_list(args.cookie)

    xss_list = load_payloads(args.xss_payloads, ["<script>alert(1)</script>", "\"><img src=x onerror=alert(1)>"])
    sqli_list = load_payloads(args.sqli_payloads, ["'", "\"", "' OR '1'='1", "' OR 1=1--"])

    print(f"Target      : {args.url}")
    print(f"Payloads    : {len(xss_list)} XSS | {len(sqli_list)} SQLi | Threads: {args.threads}")

    requester = HttpRequester(timeout=args.timeout, headers=headers, cookies=cookies, threads=args.threads)
    initial_resp = requester.send(args.method, args.url)

    if isinstance(initial_resp, dict) and "error" in initial_resp:
        print(f"{RED}[!] Connection error: {initial_resp['error']}{RESET}")
        return

    fingerprint = Fingerprinter().detect(initial_resp)

    print("[1/2] Crawling target...")
    def on_crawl(curr, mx, path_str):
        render_bar(curr, mx, f"Crawl: {path_str}")

    crawl_data = SiteCrawler(requester, max_pages=args.max_pages, max_depth=args.depth, on_progress=on_crawl).crawl(args.url)
    print()

    total_checks = count_total_checks(crawl_data["pages"], crawl_data["forms"], len(xss_list), len(sqli_list))
    print(f"[2/2] Scanning parameters ({total_checks} checks)...")

    step_counter = {"done": 0}
    def on_scan_batch(count_done, status_text):
        step_counter["done"] += count_done
        render_bar(step_counter["done"], total_checks, status_text)

    xss_scanner = XssScanner(requester, xss_list, on_batch=on_scan_batch)
    sqli_scanner = SqliScanner(requester, sqli_list, on_batch=on_scan_batch)

    for page in crawl_data["pages"]:
        xss_scanner.scan_url(page, method=args.method)
        sqli_scanner.scan_url(page, method=args.method)

    for form in crawl_data["forms"]:
        xss_scanner.scan_form(form)
        sqli_scanner.scan_form(form)

    if total_checks > 0:
        render_bar(total_checks, total_checks, "Done")
        print()

    findings = xss_scanner.get_findings() + sqli_scanner.get_findings()
    report_path = PdfReporter().generate(
        target_url=args.url,
        fingerprint=fingerprint,
        findings=findings,
        output_path=args.output,
    )

    solved_any = any(f.get("solved") for f in findings)
    status_colored = f"{GREEN}Solved{RESET}" if solved_any else f"{YELLOW}Not Solved{RESET}"
    print(f"Pages       : {len(crawl_data['pages'])} | Forms: {len(crawl_data['forms'])}")
    print(f"Frameworks  : {', '.join(fingerprint['frameworks'])}")
    print(f"Lab Status  : {status_colored}")
    print(f"PDF Report  : {report_path}")

    if findings:
        print(f"\n{GREEN}Findings:{RESET}")
        for idx, item in enumerate(findings, 1):
            payloads_preview = ", ".join(item["payloads"])
            solved_tag = f" {GREEN}[LAB SOLVED]{RESET}" if item["solved"] else ""
            print(f"  {idx}. [{item['type']}] {item['endpoint']} -> {item['location']}{solved_tag}")
            print(f"     Payloads : {payloads_preview}")
            print(f"     URL      : {item['url']}")
    else:
        print(f"\n{YELLOW}No clear vulnerabilities detected.{RESET}")


if __name__ == "__main__":
    main()
