#!/usr/bin/env python3
import argparse
import json
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from importlib import resources
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from vulninsight.core.crawler import SiteCrawler
from vulninsight.core.dom_scanner import DomXssScanner
from vulninsight.core.fingerprinter import Fingerprinter
from vulninsight.core.reporter import JsonReporter, PdfReporter, TxtReporter
from vulninsight.core.requester import HttpRequester
from vulninsight.core.sqli_scanner import SqliScanner
from vulninsight.core.xss_scanner import XssScanner

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

CYAN = "\033[96m"
RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
BLUE = "\033[94m"
MAGENTA = "\033[95m"
BOLD = "\033[1m"
RESET = "\033[0m"

SEVERITY_COLOR = {"Critical": RED, "High": RED, "Medium": YELLOW, "Low": CYAN}

banner = r"""
██╗   ██╗██╗   ██╗██╗     ███╗   ██╗██╗███╗   ██╗███████╗██╗ ██████╗ ██╗  ██╗████████╗
██║   ██║██║   ██║██║     ████╗  ██║██║████╗  ██║██╔════╝██║██╔════╝ ██║  ██║╚══██╔══╝
██║   ██║██║   ██║██║     ██╔██╗ ██║██║██╔██╗ ██║███████╗██║██║  ███╗███████║   ██║
╚██╗ ██╔╝██║   ██║██║     ██║╚██╗██║██║██╔██╗ ██║╚════██║██║██║   ██║██╔══██║   ██║
 ╚████╔╝ ╚██████╔╝███████╗██║ ╚████║██║██║╚████║███████║██║╚██████╔╝██║  ██║   ██║
  ╚═══╝   ╚═════╝ ╚══════╝╚═╝  ╚═══╝╚═╝╚═╝ ╚═══╝╚══════╝╚═╝ ╚═════╝ ╚═╝  ╚═╝   ╚═╝
"""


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


def load_payloads(file_path, default_resource_name, fallback):
    if file_path:
        path = Path(file_path)
        if path.exists():
            lines = [line.strip() for line in path.read_text(encoding="utf-8").splitlines()]
            return [line for line in lines if line and not line.startswith("#")]

    try:
        pkg_file = resources.files("vulninsight.payloads").joinpath(default_resource_name)
        lines = [line.strip() for line in pkg_file.read_text(encoding="utf-8").splitlines()]
        return [line for line in lines if line and not line.startswith("#")]
    except Exception:
        return fallback


def render_bar(current, total, label):
    total = max(total, 1)
    pct = min(100, int((current / total) * 100))
    filled = int(pct / 5)
    bar = "#" * filled + "-" * (20 - filled)
    line = f"\r[{bar}] {pct:3d}% ({current}/{total}) | {label:<40}"
    sys.stdout.write(line)
    sys.stdout.flush()


def make_live_printer(lock):
    def _printer(finding):
        with lock:
            sys.stdout.write("\n")
            sev = finding.get("severity", "Low")
            sev_color = SEVERITY_COLOR.get(sev, YELLOW)
            marker = f"{MAGENTA}{BOLD}[~]{RESET}" if finding.get("upgraded") else f"{GREEN}{BOLD}[+]{RESET}"
            label = "CONFIRMED (stronger evidence)" if finding.get("upgraded") else "FOUND"

            print(f"{marker} {sev_color}{BOLD}{sev.upper():<8}{RESET} {BOLD}{finding['type']}{RESET} {label}")
            print(f"    Endpoint : {finding['endpoint']}  ({finding['location']})")
            print(f"    Payload  : {YELLOW}{finding['payload']}{RESET}")
            print(f"    URL      : {BLUE}{finding['url']}{RESET}")
            sys.stdout.flush()

    return _printer


def count_total_checks(pages, forms, xss_count, sqli_count, dom_enabled=False, dom_probes_count=0):
    total_params = 0
    for p in pages:
        total_params += len(parse_qsl(urlsplit(p).query, keep_blank_values=True))
    for f in forms:
        total_params += len(f.get("inputs", {}))
    base_checks = total_params * (xss_count + sqli_count)
    if dom_enabled and dom_probes_count > 0:
        dom_targets = len(pages) + total_params
        base_checks += dom_targets * dom_probes_count
    return base_checks


def run_retest(previous_json_path):
    prev = json.loads(Path(previous_json_path).read_text(encoding="utf-8"))
    target_url = prev["target_url"]
    print(f"{CYAN}[Re-test mode] Target: {target_url}{RESET}")
    print("Re-running the same checks and comparing against the previous report...\n")
    return target_url, {(f["endpoint"], f["location"], f["type"]) for f in prev["findings"]}


def main():
    start_time = time.monotonic()
    print(f"{CYAN}{banner}{RESET}")

    parser = argparse.ArgumentParser(
        prog="vulninsight",
        description="VulnInsight - Web Vulnerability Scanner (Reflected/Stored/DOM XSS & Error/Boolean/Time-Based SQLi)",
    )
    parser.add_argument("-u", "--url", required=True, help="Target URL")
    parser.add_argument("-m", "--method", default="GET", choices=["GET", "POST"], help="HTTP method (default: GET)")
    parser.add_argument("-H", "--header", action="append", help="Custom header 'Key: Value'")
    parser.add_argument("-c", "--cookie", action="append", help="Cookie 'name=value'")
    parser.add_argument("-t", "--threads", type=int, default=20, help="Worker threads (default: 20)")
    parser.add_argument(
        "-s", "--scan", "--vuln", dest="scan", default="both", choices=["xss", "sqli", "both"],
        help="Which vulnerability class to test: xss | sqli | both (default: both)",
    )
    parser.add_argument("--max-pages", type=int, default=12, help="Max pages to crawl (default: 12)")
    parser.add_argument("--depth", type=int, default=2, help="Max crawl depth (default: 2)")
    parser.add_argument("--xss-payloads", default=None, help="Custom XSS payloads file")
    parser.add_argument("--sqli-payloads", default=None, help="Custom SQLi payloads file")
    parser.add_argument("-o", "--output", default="reports/report.pdf", help="Report path (.pdf, .txt, or .json)")
    parser.add_argument("--json", dest="json_output", default=None, help="Also write a machine-readable JSON report to this path")
    parser.add_argument("--timeout", type=int, default=5, help="Timeout in seconds (default: 5)")
    parser.add_argument("--insecure", action="store_true", help="Disable TLS certificate verification")
    parser.add_argument("--delay", type=float, default=0.0, help="Seconds to wait between requests (default: 0)")
    parser.add_argument(
        "--no-time-based",
        action="store_true",
        help="Disable time-based blind SQLi checks (enabled by default in SQLi scans)",
    )
    parser.add_argument("--time-based", action="store_true", help="Explicitly enable time-based blind SQLi checks")
    parser.add_argument("--time-delay", type=int, default=5, help="Seconds used for SLEEP()/WAITFOR probes (default: 5)")
    parser.add_argument("--no-boolean", action="store_true", help="Skip boolean TRUE/FALSE blind SQLi check")
    parser.add_argument(
        "--no-dom",
        action="store_true",
        help="Skip browser DOM XSS check (DOM XSS runs by default when scanning XSS)",
    )
    parser.add_argument("--quiet", action="store_true", help="Don't print findings live as they're found")
    parser.add_argument("--retest", default=None, help="Path to a previous JSON report to compare findings")

    args = parser.parse_args()

    headers = parse_kv_list(args.header)
    cookies = parse_kv_list(args.cookie)

    run_xss = args.scan in ("xss", "both")
    run_sqli = args.scan in ("sqli", "both")
    run_time_based = run_sqli and (not args.no_time_based or args.time_based)
    run_dom = run_xss and (not args.no_dom)

    xss_list = (
        load_payloads(args.xss_payloads, "xss.txt", ["<script>alert(1)</script>", "\"><img src=x onerror=alert(1)>"])
        if run_xss
        else []
    )
    sqli_list = (
        load_payloads(args.sqli_payloads, "sqli.txt", ["'", "\"", "' OR '1'='1", "' OR 1=1--"])
        if run_sqli
        else []
    )

    previous_findings_keys = None
    if args.retest:
        _, previous_findings_keys = run_retest(args.retest)

    print(f"Target      : {args.url}")
    payloads_summary = " | ".join(
        part
        for part in [
            f"{len(xss_list)} XSS (Reflected+Stored{', +DOM' if run_dom else ''})" if run_xss else None,
            f"{len(sqli_list)} SQLi (Error+Boolean{', +Time' if run_time_based else ''})" if run_sqli else None,
        ]
        if part
    )
    extra_flags = []
    if args.insecure:
        extra_flags.append("insecure-TLS")
    if args.delay:
        extra_flags.append(f"delay={args.delay}s")
    if run_sqli and run_time_based:
        extra_flags.append(f"time-based(SLEEP {args.time_delay}s)")
    flags_summary = f" | {', '.join(extra_flags)}" if extra_flags else ""
    print(f"Payloads    : {payloads_summary} | Threads: {args.threads}{flags_summary}")

    requester = HttpRequester(
        timeout=args.timeout,
        headers=headers,
        cookies=cookies,
        threads=args.threads,
        verify=not args.insecure,
        delay=args.delay,
    )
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

    dom_probes_count = len(DomXssScanner.DEFAULT_PROBES) if run_dom else 0
    total_checks = count_total_checks(
        crawl_data["pages"],
        crawl_data["forms"],
        len(xss_list),
        len(sqli_list),
        dom_enabled=run_dom,
        dom_probes_count=dom_probes_count,
    )
    print(f"[2/2] Scanning parameters ({total_checks} checks)...")

    ui_lock = threading.Lock()
    step_counter = {"done": 0}

    def on_scan_batch(count_done, status_text):
        with ui_lock:
            step_counter["done"] += count_done
            render_bar(min(step_counter["done"], total_checks), total_checks, status_text)

    live_printer = None if args.quiet else make_live_printer(ui_lock)

    xss_scanner = XssScanner(requester, xss_list, on_batch=on_scan_batch, on_finding=live_printer) if run_xss else None
    dom_scanner = (
        DomXssScanner(
            requester,
            headers=headers,
            cookies=cookies,
            verify=not args.insecure,
            on_batch=on_scan_batch,
            on_finding=live_printer,
            timeout_ms=max(2000, args.timeout * 1000),
        )
        if run_dom
        else None
    )
    sqli_scanner = (
        SqliScanner(
            requester,
            sqli_list,
            on_batch=on_scan_batch,
            on_finding=live_printer,
            time_based=run_time_based,
            time_delay=args.time_delay,
            boolean_based=not args.no_boolean,
        )
        if run_sqli
        else None
    )

    http_jobs = []
    for page in crawl_data["pages"]:
        if xss_scanner:
            http_jobs.append(lambda p=page: xss_scanner.scan_url(p, method=args.method))
        if sqli_scanner:
            http_jobs.append(lambda p=page: sqli_scanner.scan_url(p, method=args.method))

    for form in crawl_data["forms"]:
        if xss_scanner:
            http_jobs.append(lambda f=form: xss_scanner.scan_form(f))
        if sqli_scanner:
            http_jobs.append(lambda f=form: sqli_scanner.scan_form(f))

    if http_jobs:
        if args.delay > 0 or args.threads == 1 or len(http_jobs) == 1:
            for job in http_jobs:
                job()
        else:
            job_workers = min(args.threads, len(http_jobs))
            with ThreadPoolExecutor(max_workers=job_workers) as pool:
                list(pool.map(lambda fn: fn(), http_jobs))

    if dom_scanner:
        try:
            for page in crawl_data["pages"]:
                dom_scanner.scan_url(page, method=args.method)
            for form in crawl_data["forms"]:
                dom_scanner.scan_form(form)
            if dom_scanner._unavailable_reason:
                with ui_lock:
                    sys.stdout.write("\n")
                    print(f"{YELLOW}[!] DOM XSS browser skipped: {dom_scanner._unavailable_reason}{RESET}")
        finally:
            dom_scanner.close()

    if total_checks > 0:
        render_bar(total_checks, total_checks, "Done")
        print()

    findings = (
        (xss_scanner.get_findings() if xss_scanner else [])
        + (dom_scanner.get_findings() if dom_scanner else [])
        + (sqli_scanner.get_findings() if sqli_scanner else [])
    )

    out_path_obj = Path(args.output)
    ext = out_path_obj.suffix.lower()

    if ext == ".txt":
        primary_report_path = TxtReporter().generate(
            target_url=args.url,
            fingerprint=fingerprint,
            findings=findings,
            output_path=args.output,
        )
        report_label = "TXT Report  "
    elif ext == ".json":
        primary_report_path = JsonReporter().generate(
            target_url=args.url,
            fingerprint=fingerprint,
            findings=findings,
            output_path=args.output,
        )
        report_label = "JSON Report "
    else:
        primary_report_path = PdfReporter().generate(
            target_url=args.url,
            fingerprint=fingerprint,
            findings=findings,
            output_path=args.output,
        )
        report_label = "PDF Report  "

    json_path = None
    if args.json_output:
        json_path = JsonReporter().generate(
            target_url=args.url,
            fingerprint=fingerprint,
            findings=findings,
            output_path=args.json_output,
        )
    elif ext != ".json":
        json_path = JsonReporter().generate(
            target_url=args.url,
            fingerprint=fingerprint,
            findings=findings,
            output_path=str(out_path_obj.with_suffix(".json")),
        )

    elapsed_total = time.monotonic() - start_time
    print(f"Elapsed     : {elapsed_total:.2f}s")
    print(f"Pages       : {len(crawl_data['pages'])} | Forms: {len(crawl_data['forms'])}")
    print(f"Frameworks  : {', '.join(fingerprint['frameworks'])}")
    print(f"Findings    : {len(findings)}")
    print(f"{report_label}: {primary_report_path}")
    if json_path and json_path != primary_report_path:
        print(f"JSON Report : {json_path}")

    if findings:
        print(f"\n{GREEN}Findings:{RESET}")
        current_keys = set()
        for idx, item in enumerate(findings, 1):
            key = (item["endpoint"], item["location"], item["type"])
            current_keys.add(key)
            status_tag = ""
            if previous_findings_keys is not None:
                status_tag = f"{YELLOW}[STILL PRESENT]{RESET}" if key in previous_findings_keys else f"{RED}[NEW]{RESET}"
            print(f"  {idx}. [{item['severity']}] [{item['type']}] {item['endpoint']} -> {item['location']} {status_tag}")
            print(f"     Payload  : {item['payload']}")
            print(f"     URL      : {item['url']}")

        if previous_findings_keys is not None:
            fixed = previous_findings_keys - current_keys
            if fixed:
                print(f"\n{GREEN}Fixed since previous scan:{RESET}")
                for endpoint, location, vtype in fixed:
                    print(f"  - [{vtype}] {endpoint} -> {location}")
    else:
        print(f"\n{YELLOW}No clear vulnerabilities detected.{RESET}")


if __name__ == "__main__":
    main()
