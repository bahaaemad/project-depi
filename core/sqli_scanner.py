from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


class SqliScanner:
    DB_ERRORS = {
        "MySQL": ["you have an error in your sql syntax", "warning: mysql", "mysql_fetch"],
        "PostgreSQL": ["pg_query()", "postgresql", "unterminated quoted string"],
        "SQLite": ["sqlite3.operationalerror", "sqlite error", "unrecognized token"],
        "MSSQL": ["unclosed quotation mark after the character string", "microsoft ole db provider for sql server"],
    }

    def __init__(self, requester, payloads, on_batch=None):
        self.requester = requester
        self.payloads = payloads
        self.on_batch = on_batch
        self._grouped = {}

    def _detect_db_error(self, body_lower):
        for db_name, signatures in self.DB_ERRORS.items():
            for sig in signatures:
                if sig in body_lower:
                    return db_name
        return None

    def _check_solved(self, body):
        low = (body or "").lower()
        return "congratulations, you solved the lab" in low or "lab is solved" in low

    def _add_hit(self, path_key, location, payload, resp, baseline_len, url):
        body = resp.text or ""
        body_lower = body.lower()
        db_match = self._detect_db_error(body_lower)
        len_diff = abs(len(body) - baseline_len)
        is_500 = resp.status_code >= 500
        solved = self._check_solved(body)

        reasons = []
        if db_match:
            reasons.append(f"DB error ({db_match})")
        if is_500:
            reasons.append(f"HTTP {resp.status_code}")
        if len_diff > 500:
            reasons.append(f"length diff ({len_diff} chars)")

        if not reasons:
            return

        reason_str = ", ".join(reasons)
        key = ("SQLi", path_key, location)
        if key not in self._grouped:
            self._grouped[key] = {
                "type": "SQL Injection",
                "endpoint": path_key,
                "location": location,
                "payloads": [],
                "status_codes": set(),
                "reasons": set(),
                "sample_url": url,
                "solved": False,
            }

        entry = self._grouped[key]
        if payload not in entry["payloads"]:
            entry["payloads"].append(payload)
        entry["status_codes"].add(resp.status_code)
        entry["reasons"].add(reason_str)
        if solved:
            entry["solved"] = True
            entry["sample_url"] = url

    def scan_url(self, url, method="GET"):
        parts = urlsplit(url)
        query_params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if not query_params:
            return

        path_key = f"{method} {parts.path or '/'}"
        baseline_resp = self.requester.send(method, url)
        baseline_len = len(baseline_resp.text) if not isinstance(baseline_resp, dict) else 0

        for param in query_params:
            location = f"query:{param}"
            tasks = []
            meta = []
            for payload in self.payloads:
                mutated = query_params.copy()
                mutated[param] = f"{query_params[param]}{payload}"
                target_url = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(mutated), parts.fragment))
                tasks.append((method, target_url, None, None))
                meta.append((payload, target_url))

            responses = self.requester.map_send(tasks)
            if self.on_batch:
                self.on_batch(len(tasks), f"SQLi {path_key} [{param}]")

            for (payload, target_url), resp in zip(meta, responses):
                if isinstance(resp, dict) and "error" in resp:
                    continue
                self._add_hit(path_key, location, payload, resp, baseline_len, target_url)

    def scan_form(self, form):
        action_url = form["action_url"]
        method = form["method"]
        path_key = f"{method} {urlsplit(action_url).path or '/'}"
        base_inputs = form["inputs"]

        baseline_resp = (
            self.requester.send(method, action_url, data=base_inputs)
            if method == "POST"
            else self.requester.send("GET", action_url, params=base_inputs)
        )
        baseline_len = len(baseline_resp.text) if not isinstance(baseline_resp, dict) else 0

        for field_name in base_inputs:
            location = f"form:{field_name}"
            tasks = []
            meta = []
            for payload in self.payloads:
                mutated = base_inputs.copy()
                mutated[field_name] = f"{base_inputs[field_name]}{payload}"
                if method == "POST":
                    tasks.append(("POST", action_url, None, mutated))
                else:
                    tasks.append(("GET", action_url, mutated, None))
                meta.append(payload)

            responses = self.requester.map_send(tasks)
            if self.on_batch:
                self.on_batch(len(tasks), f"SQLi {path_key} [{field_name}]")

            for payload, resp in zip(meta, responses):
                if isinstance(resp, dict) and "error" in resp:
                    continue
                self._add_hit(path_key, location, payload, resp, baseline_len, action_url)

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
                "reason": " | ".join(sorted(item["reasons"])),
            })
        return out
