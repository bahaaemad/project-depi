import html
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


class XssScanner:
    def __init__(self, requester, payloads, on_batch=None):
        self.requester = requester
        self.payloads = payloads
        self.on_batch = on_batch
        self._grouped = {}

    def _is_reflected_unencoded(self, body, payload):
        if payload in body:
            return True
        unescaped = html.unescape(body)
        return payload in unescaped and html.escape(payload) not in body

    def _check_solved(self, body):
        low = (body or "").lower()
        return "congratulations, you solved the lab" in low or "lab is solved" in low

    def _add_hit(self, path_key, location, payload, status_code, url, solved):
        key = ("XSS", path_key, location)
        if key not in self._grouped:
            self._grouped[key] = {
                "type": "Reflected XSS",
                "endpoint": path_key,
                "location": location,
                "payloads": [],
                "status_codes": set(),
                "sample_url": url,
                "solved": False,
                "reason": "Payload reflected unencoded in response",
            }
        entry = self._grouped[key]
        if payload not in entry["payloads"]:
            entry["payloads"].append(payload)
        entry["status_codes"].add(status_code)
        if solved:
            entry["solved"] = True
            entry["sample_url"] = url

    def scan_url(self, url, method="GET"):
        parts = urlsplit(url)
        query_params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if not query_params:
            return

        path_key = f"{method} {parts.path or '/'}"
        for param in query_params:
            location = f"query:{param}"
            tasks = []
            meta = []
            for payload in self.payloads:
                mutated = query_params.copy()
                mutated[param] = payload
                target_url = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(mutated), parts.fragment))
                tasks.append((method, target_url, None, None))
                meta.append((payload, target_url))

            responses = self.requester.map_send(tasks)
            if self.on_batch:
                self.on_batch(len(tasks), f"XSS {path_key} [{param}]")

            for (payload, target_url), resp in zip(meta, responses):
                if isinstance(resp, dict) and "error" in resp:
                    continue
                body = resp.text or ""
                if self._is_reflected_unencoded(body, payload):
                    self._add_hit(path_key, location, payload, resp.status_code, target_url, self._check_solved(body))

    def scan_form(self, form):
        action_url = form["action_url"]
        method = form["method"]
        path_key = f"{method} {urlsplit(action_url).path or '/'}"
        base_inputs = form["inputs"]

        for field_name in base_inputs:
            location = f"form:{field_name}"
            tasks = []
            meta = []
            for payload in self.payloads:
                mutated = base_inputs.copy()
                mutated[field_name] = payload
                if method == "POST":
                    tasks.append(("POST", action_url, None, mutated))
                else:
                    tasks.append(("GET", action_url, mutated, None))
                meta.append(payload)

            responses = self.requester.map_send(tasks)
            if self.on_batch:
                self.on_batch(len(tasks), f"XSS {path_key} [{field_name}]")

            for payload, resp in zip(meta, responses):
                if isinstance(resp, dict) and "error" in resp:
                    continue
                body = resp.text or ""
                if self._is_reflected_unencoded(body, payload):
                    self._add_hit(path_key, location, payload, resp.status_code, action_url, self._check_solved(body))

    def get_findings(self):
        out = []
        for item in self._grouped.values():
            out.append({
                "type": item["type"],
                "endpoint": item["endpoint"],
                "location": item["location"],
                "payloads": item["payloads"],
                "status_codes": sorted(item["status_codes"]),
                "url": item["sample_url"],
                "solved": item["solved"],
                "reason": item["reason"],
            })
        return out
