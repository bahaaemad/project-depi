import secrets
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from vulninsight.core.crawler import extract_forms


class DomXssScanner:
    """
    Browser-backed DOM XSS scanner using Playwright + Chromium.
    Detects client-side execution via dialog events (alert/confirm/prompt)
    across query parameters, URL hash (#), and HTML forms.
    """

    DEFAULT_PROBES = [
        "<script>alert(1)</script>",
        "\"><img src=x onerror=alert(1)>",
        "'><img src=x onerror=alert(1)>",
        "<svg onload=alert(1)>",
        "\"><svg onload=alert(1)>",
        "'><svg onload=alert(1)>",
        "javascript:alert(1)",
        "#<img src=x onerror=alert(1)>",
        "#<script>alert(1)</script>",
    ]

    def __init__(
        self,
        requester,
        payloads=None,
        headers=None,
        cookies=None,
        verify=True,
        on_batch=None,
        on_finding=None,
        timeout_ms=4500,
    ):
        self.requester = requester
        self.payloads = payloads if payloads else self.DEFAULT_PROBES
        self.headers = dict(headers) if headers else {}
        self.cookies = dict(cookies) if cookies else {}
        self.verify = verify
        self.on_batch = on_batch
        self.on_finding = on_finding
        self.timeout_ms = max(1500, int(timeout_ms))
        self._grouped = {}
        self._playwright = None
        self._browser = None
        self._context = None
        self._unavailable_reason = None

    def _make_marker(self):
        return "vidom" + secrets.token_hex(4)

    def _instantiate(self, raw_payload, marker):
        if "alert(1)" in raw_payload:
            return raw_payload.replace("alert(1)", f"alert('{marker}')")
        return f"{raw_payload}/*{marker}*/"

    def _ensure_browser(self):
        if self._context is not None:
            return True
        if self._unavailable_reason is not None:
            return False
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            self._unavailable_reason = "Playwright package not installed"
            return False

        try:
            self._playwright = sync_playwright().start()
            self._browser = self._playwright.chromium.launch(headless=True)
            ctx_kwargs = {
                "ignore_https_errors": not self.verify,
                "user_agent": self.headers.get("User-Agent", "VulnInsight/4.1 (Linux)"),
            }
            extra_headers = {k: v for k, v in self.headers.items() if k.lower() != "user-agent"}
            if extra_headers:
                ctx_kwargs["extra_http_headers"] = extra_headers

            self._context = self._browser.new_context(**ctx_kwargs)

            if self.cookies:
                cookie_list = []
                for name, val in self.cookies.items():
                    cookie_list.append({"name": name, "value": val, "url": "http://127.0.0.1"})
                # Also attach domain/path cookies per target origin when navigating
            return True
        except Exception as exc:
            self._unavailable_reason = str(exc)
            self.close()
            return False

    def _set_origin_cookies(self, page, url):
        if not self.cookies:
            return
        parts = urlsplit(url)
        if not parts.scheme or not parts.netloc:
            return
        origin = f"{parts.scheme}://{parts.netloc}"
        entries = [
            {"name": k, "value": v, "url": origin}
            for k, v in self.cookies.items()
        ]
        try:
            self._context.add_cookies(entries)
        except Exception:
            pass

    def close(self):
        for obj, method in (
            (self._context, "close"),
            (self._browser, "close"),
            (self._playwright, "stop"),
        ):
            if obj is not None:
                try:
                    getattr(obj, method)()
                except Exception:
                    pass
        self._context = None
        self._browser = None
        self._playwright = None

    def _add_hit(self, path_key, location, payload, url, reason):
        key = ("DOM-XSS", path_key, location)
        is_new = key not in self._grouped
        if is_new:
            self._grouped[key] = {
                "type": "DOM XSS",
                "endpoint": path_key,
                "location": location,
                "payload": payload,
                "status_codes": [200],
                "sample_url": url,
                "reason": reason,
                "severity": "High",
            }
            if self.on_finding:
                self.on_finding(
                    {
                        "type": "DOM XSS",
                        "endpoint": path_key,
                        "location": location,
                        "payload": payload,
                        "url": url,
                        "severity": "High",
                        "reason": reason,
                        "upgraded": False,
                    }
                )

    def _visit_and_check_marker(self, url, marker, submit_form=None):
        triggered_messages = []
        page = self._context.new_page()
        page.set_default_timeout(self.timeout_ms)

        def on_dialog(dialog):
            try:
                triggered_messages.append(dialog.message or "")
                dialog.dismiss()
            except Exception:
                pass

        page.on("dialog", on_dialog)
        try:
            self._set_origin_cookies(page, url)
            page.goto(url, wait_until="domcontentloaded", timeout=self.timeout_ms)
            try:
                page.wait_for_timeout(250)
            except Exception:
                pass

            if submit_form is not None:
                field_name, field_val, form_action = submit_form
                try:
                    form_locator = page.locator("form").first
                    if form_locator.count() > 0:
                        inp = form_locator.locator(f'[name="{field_name}"]').first
                        if inp.count() > 0:
                            inp.fill(field_val)
                        submit_btn = form_locator.locator('button[type="submit"], input[type="submit"]').first
                        if submit_btn.count() > 0:
                            submit_btn.click(timeout=self.timeout_ms)
                        else:
                            inp.press("Enter", timeout=self.timeout_ms)
                        try:
                            page.wait_for_timeout(350)
                        except Exception:
                            pass
                except Exception:
                    pass

            # Try clicking interactive elements that might trigger DOM sinks
            if not triggered_messages:
                try:
                    for el in page.locator("a, button, [onclick]").all()[:5]:
                        try:
                            el.click(timeout=800)
                            page.wait_for_timeout(150)
                            if triggered_messages:
                                break
                        except Exception:
                            continue
                except Exception:
                    pass

        except Exception:
            pass
        finally:
            try:
                page.close()
            except Exception:
                pass

        for msg in triggered_messages:
            if marker in msg or "1" in msg:
                return True, msg
        return False, ""

    def scan_url(self, url, method="GET"):
        if not self._ensure_browser():
            return

        parts = urlsplit(url)
        path_key = f"{method} {parts.path or '/'}"
        query_params = dict(parse_qsl(parts.query, keep_blank_values=True))

        # 1) Query parameters DOM test
        for param in query_params:
            location = f"query:{param}"
            found = False
            for raw_payload in self.payloads:
                clean_raw = raw_payload[1:] if raw_payload.startswith("#") else raw_payload
                marker = self._make_marker()
                payload = self._instantiate(clean_raw, marker)
                mutated = query_params.copy()
                mutated[param] = payload
                target_url = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(mutated), parts.fragment))
                fired, msg = self._visit_and_check_marker(target_url, marker)
                if fired:
                    self._add_hit(
                        path_key,
                        location,
                        payload,
                        target_url,
                        f"Client-side DOM execution confirmed in browser ({msg or marker})",
                    )
                    found = True
                    break
            if self.on_batch:
                self.on_batch(len(self.payloads), f"DOM-XSS {path_key} [{param}]")
            if found:
                continue

        # 2) URL fragment (#) DOM source test
        hash_location = "fragment:#"
        hash_found = False
        for raw_payload in self.payloads:
            frag_val = raw_payload[1:] if raw_payload.startswith("#") else raw_payload
            marker = self._make_marker()
            payload = self._instantiate(frag_val, marker)
            target_url = urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, payload))
            fired, msg = self._visit_and_check_marker(target_url, marker)
            if fired:
                self._add_hit(
                    path_key,
                    hash_location,
                    f"#{payload}",
                    target_url,
                    f"DOM XSS via URL fragment/hash confirmed in browser ({msg or marker})",
                )
                hash_found = True
                break
        if self.on_batch:
            self.on_batch(len(self.payloads), f"DOM-XSS {path_key} [fragment]")
        _ = hash_found

    def scan_form(self, form):
        if not self._ensure_browser():
            return

        page_url = form.get("page_url") or form["action_url"]
        action_url = form["action_url"]
        method = form["method"]
        path_key = f"{method} {urlsplit(action_url).path or '/'}"
        base_inputs = form.get("inputs") or {}
        dynamic_fields = set(form.get("dynamic_fields") or [])

        for field_name in base_inputs:
            if field_name in dynamic_fields:
                continue
            location = f"form:{field_name}"
            for raw_payload in self.payloads:
                clean_raw = raw_payload[1:] if raw_payload.startswith("#") else raw_payload
                marker = self._make_marker()
                payload = self._instantiate(clean_raw, marker)
                fired, msg = self._visit_and_check_marker(
                    page_url,
                    marker,
                    submit_form=(field_name, payload, action_url),
                )
                if fired:
                    self._add_hit(
                        path_key,
                        location,
                        payload,
                        page_url,
                        f"DOM XSS triggered on form submission in browser ({msg or marker})",
                    )
                    break
            if self.on_batch:
                self.on_batch(len(self.payloads), f"DOM-XSS {path_key} [{field_name}]")

    def get_findings(self):
        return list(self._grouped.values())
