import html
import secrets
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from bs4 import BeautifulSoup

from vulninsight.core.crawler import extract_forms


class XssScanner:
    EVENT_ATTRS = ("onerror", "onload", "onfocus", "ontoggle", "onclick", "onmouseover")
    URI_ATTRS = ("href", "src", "action", "formaction", "data")

    def __init__(self, requester, payloads, on_batch=None, on_finding=None):
        self.requester = requester
        self.payloads = payloads
        self.on_batch = on_batch
        self.on_finding = on_finding
        self._grouped = {}

    def _make_marker(self):
        return "vi" + secrets.token_hex(4)

    def _instantiate(self, raw_payload, marker):
        if "alert(1)" in raw_payload:
            return raw_payload.replace("alert(1)", f"alert('{marker}')")
        return raw_payload

    def _format_for_field(self, payload, field_name, field_type):
        low_name = (field_name or "").lower()
        low_type = (field_type or "text").lower()
        low_payload = payload.strip().lower()

        if low_type == "email" or "email" in low_name or "mail" in low_name:
            if low_payload.startswith("javascript:"):
                return None
            return f"{payload}@gmail.com"

        if low_type == "url" or "website" in low_name or "url" in low_name:
            if low_payload.startswith("javascript:"):
                return payload
            return f"https://example.com/{payload}"

        return payload

    def _is_executable_reflection(self, body, raw_payload, sent_payload, marker):
        if not body or not sent_payload:
            return False

        has_marker = marker in body
        if not has_marker and sent_payload not in body and raw_payload not in body:
            unescaped = html.unescape(body)
            return sent_payload in unescaped and html.escape(sent_payload) not in body

        low_raw = raw_payload.strip().lower()

        if low_raw.startswith("javascript:"):
            soup = BeautifulSoup(body, "html.parser")
            for tag in soup.find_all(True):
                for attr in self.URI_ATTRS:
                    val = tag.get(attr)
                    if isinstance(val, str) and val.strip().lower().startswith("javascript:"):
                        if marker in val or sent_payload.lower() in val.lower():
                            return True
            return False

        if "<" in raw_payload and ">" in raw_payload:
            if sent_payload not in body and raw_payload not in body:
                return False
            soup = BeautifulSoup(body, "html.parser")
            if "<script" in low_raw:
                for sc in soup.find_all("script"):
                    if has_marker and marker in (sc.string or sc.get_text() or ""):
                        return True
            for tag in soup.find_all(True):
                if tag.name in ("svg", "img", "details", "iframe", "body"):
                    for attr_name, attr_val in tag.attrs.items():
                        if attr_name.lower() in self.EVENT_ATTRS and has_marker and marker in str(attr_val):
                            return True
            return False

        if any(ev in low_raw for ev in self.EVENT_ATTRS):
            if sent_payload not in body and raw_payload not in body:
                return False
            soup = BeautifulSoup(body, "html.parser")
            for tag in soup.find_all(True):
                for attr_name, attr_val in tag.attrs.items():
                    if attr_name.lower() in self.EVENT_ATTRS and has_marker and marker in str(attr_val):
                        return True
            return False

        if sent_payload in body:
            return True
        unescaped = html.unescape(body)
        return sent_payload in unescaped and html.escape(sent_payload) not in body

    def _add_hit(self, vuln_type, path_key, location, payload, status_code, url, reason):
        key = ("XSS", path_key, location)
        is_new = key not in self._grouped
        if is_new:
            self._grouped[key] = {
                "type": vuln_type,
                "endpoint": path_key,
                "location": location,
                "payload": payload,
                "status_codes": set(),
                "sample_url": url,
                "reason": reason,
                "severity": "High",
            }
        entry = self._grouped[key]
        entry["status_codes"].add(status_code)

        if is_new and self.on_finding:
            self.on_finding(
                {
                    "type": vuln_type,
                    "endpoint": path_key,
                    "location": location,
                    "payload": payload,
                    "url": url,
                    "severity": "High",
                    "reason": reason,
                    "upgraded": False,
                }
            )

    def _canary_reflects(self, send_fn):
        canary = "vicnry" + secrets.token_hex(3)
        resp = send_fn(canary)
        if isinstance(resp, dict) and "error" in resp:
            return True
        return canary in (resp.text or "")

    def scan_url(self, url, method="GET"):
        parts = urlsplit(url)
        query_params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if not query_params:
            return

        path_key = f"{method} {parts.path or '/'}"
        for param in query_params:
            location = f"query:{param}"

            def build_url(val):
                mutated = query_params.copy()
                mutated[param] = val
                return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(mutated), parts.fragment))

            if not self._canary_reflects(lambda c: self.requester.send(method, build_url(c))):
                if self.on_batch:
                    self.on_batch(len(self.payloads), f"XSS {path_key} [{param}] (skipped)")
                continue

            tasks = []
            meta = []
            for raw_payload in self.payloads:
                marker = self._make_marker()
                instance_payload = self._instantiate(raw_payload, marker)
                sent_payload = self._format_for_field(instance_payload, param, "text")
                if not sent_payload:
                    continue
                target_url = build_url(sent_payload)
                tasks.append((method, target_url, None, None))
                meta.append((raw_payload, sent_payload, target_url, marker))

            responses = self.requester.map_send(tasks)
            if self.on_batch:
                self.on_batch(len(self.payloads), f"XSS {path_key} [{param}]")

            for (raw_payload, sent_payload, target_url, marker), resp in zip(meta, responses):
                if isinstance(resp, dict) and "error" in resp:
                    continue
                body = resp.text or ""
                if self._is_executable_reflection(body, raw_payload, sent_payload, marker):
                    self._add_hit(
                        "Reflected XSS",
                        path_key,
                        location,
                        sent_payload,
                        resp.status_code,
                        target_url,
                        "Executable XSS context confirmed in HTML DOM (unique marker fired)",
                    )
                    break

    def _refresh_dynamic_values(self, form):
        dyn = form.get("dynamic_fields") or []
        if not dyn:
            return {}
        resp = self.requester.send("GET", form["page_url"])
        if isinstance(resp, dict) and "error" in resp:
            return {}
        fresh_forms = extract_forms(form["page_url"], resp.text or "")
        for f in fresh_forms:
            if f["action_url"] == form["action_url"] and f["method"] == form["method"]:
                return {k: f["inputs"][k] for k in dyn if k in f["inputs"]}
        return {}

    def scan_form(self, form):
        action_url = form["action_url"]
        page_url = form.get("page_url") or action_url
        method = form["method"]
        path_key = f"{method} {urlsplit(action_url).path or '/'}"
        base_inputs = form["inputs"]
        input_types = form.get("input_types", {})
        has_dynamic = bool(form.get("dynamic_fields"))

        for field_name in base_inputs:
            if field_name in (form.get("dynamic_fields") or []):
                continue
            location = f"form:{field_name}"
            field_type = input_types.get(field_name, "text")
            sequential = has_dynamic

            prepared = []
            for raw_payload in self.payloads:
                marker = self._make_marker()
                instance_payload = self._instantiate(raw_payload, marker)
                sent_payload = self._format_for_field(instance_payload, field_name, field_type)
                if not sent_payload:
                    continue
                prepared.append((raw_payload, sent_payload, marker))

            if self.on_batch:
                self.on_batch(len(self.payloads), f"XSS {path_key} [{field_name}]")

            found = False
            if sequential:
                for raw_payload, sent_payload, marker in prepared:
                    if found:
                        break
                    mutated = base_inputs.copy()
                    mutated[field_name] = sent_payload
                    mutated.update(self._refresh_dynamic_values(form))
                    resp = (
                        self.requester.send("POST", action_url, None, mutated)
                        if method == "POST"
                        else self.requester.send("GET", action_url, mutated, None)
                    )
                    found = self._evaluate_form_response(
                        resp, raw_payload, sent_payload, marker, method, path_key, location, action_url
                    )
                if not found and method == "POST" and prepared:
                    page_resp = self.requester.send("GET", page_url)
                    if not (isinstance(page_resp, dict) and "error" in page_resp):
                        persisted_body = page_resp.text or ""
                        for raw_payload, sent_payload, marker in prepared:
                            if self._is_executable_reflection(persisted_body, raw_payload, sent_payload, marker):
                                self._add_hit(
                                    "Stored XSS",
                                    path_key,
                                    location,
                                    sent_payload,
                                    page_resp.status_code,
                                    page_url,
                                    "Persisted executable XSS context confirmed after POST submission (unique marker fired)",
                                )
                                break
            else:
                tasks = []
                meta = []
                for raw_payload, sent_payload, marker in prepared:
                    mutated = base_inputs.copy()
                    mutated[field_name] = sent_payload
                    if method == "POST":
                        tasks.append(("POST", action_url, None, mutated))
                    else:
                        tasks.append(("GET", action_url, mutated, None))
                    meta.append((raw_payload, sent_payload, marker))

                responses = self.requester.map_send(tasks)
                for (raw_payload, sent_payload, marker), resp in zip(meta, responses):
                    if self._evaluate_form_response(
                        resp, raw_payload, sent_payload, marker, method, path_key, location, action_url
                    ):
                        found = True
                        break

                if not found and method == "POST" and prepared:
                    check_url = page_url
                    for resp in reversed(responses):
                        if not isinstance(resp, dict) and getattr(resp, "url", None) and resp.url != page_url:
                            check_url = resp.url
                            break
                    page_resp = self.requester.send("GET", check_url)
                    if not (isinstance(page_resp, dict) and "error" in page_resp):
                        persisted_body = page_resp.text or ""
                        for raw_payload, sent_payload, marker in prepared:
                            if self._is_executable_reflection(persisted_body, raw_payload, sent_payload, marker):
                                self._add_hit(
                                    "Stored XSS",
                                    path_key,
                                    location,
                                    sent_payload,
                                    page_resp.status_code,
                                    check_url,
                                    "Persisted executable XSS context confirmed after POST submission (unique marker fired)",
                                )
                                break

    def _evaluate_form_response(
        self, resp, raw_payload, sent_payload, marker, method, path_key, location, action_url
    ):
        if isinstance(resp, dict) and "error" in resp:
            return False
        direct_body = resp.text or ""
        if self._is_executable_reflection(direct_body, raw_payload, sent_payload, marker):
            vuln_type = "Stored XSS" if method == "POST" else "Reflected XSS"
            self._add_hit(
                vuln_type,
                path_key,
                location,
                sent_payload,
                resp.status_code,
                action_url,
                "Executable XSS context confirmed in HTML DOM (unique marker fired)",
            )
            return True
        return False

    def get_findings(self):
        out = []
        for item in self._grouped.values():
            out.append(
                {
                    "type": item["type"],
                    "endpoint": item["endpoint"],
                    "location": item["location"],
                    "payload": item["payload"],
                    "status_codes": sorted(item["status_codes"]),
                    "url": item["sample_url"],
                    "reason": item["reason"],
                    "severity": item["severity"],
                }
            )
        return out
