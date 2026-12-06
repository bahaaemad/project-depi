from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from vulninsight.core.crawler import extract_forms


class SqliScanner:
    """
    Covers three SQL Injection detection techniques:
      1. Error-based SQLi (DB error signatures + HTTP 500 + response length anomalies)
      2. Boolean-based blind SQLi (TRUE vs FALSE conditional response comparison)
      3. Time-based blind SQLi (SLEEP / pg_sleep / WAITFOR DELAY timing probes + confirmation)
    """

    DB_ERRORS = {
        "MySQL": ["you have an error in your sql syntax", "warning: mysql", "mysql_fetch"],
        "PostgreSQL": ["pg_query()", "postgresql", "unterminated quoted string"],
        "SQLite": ["sqlite3.operationalerror", "sqlite error", "unrecognized token"],
        "MSSQL": ["unclosed quotation mark after the character string", "microsoft ole db provider for sql server"],
    }

    TAUTOLOGY_OR_BYPASS_MARKERS = (
        " or ",
        " union ",
        "--",
        "#",
        "admin",
        "administrator",
    )

    TIME_BASED_PAYLOADS = (
        "' AND SLEEP({d})-- -",
        "\" AND SLEEP({d})-- -",
        "' OR SLEEP({d})-- -",
        "') AND SLEEP({d})-- -",
        "')) AND SLEEP({d})-- -",
        "' AND SLEEP({d})#",
        "' AND pg_sleep({d})-- -",
        "\" AND pg_sleep({d})-- -",
        "';WAITFOR DELAY '0:0:{d}'--",
        "';WAITFOR DELAY '0:0:{d}'-- -",
    )

    BOOLEAN_TRUE_PAYLOAD = "' AND '1'='1"
    BOOLEAN_FALSE_PAYLOAD = "' AND '1'='2"

    def __init__(
        self, requester, payloads, on_batch=None, on_finding=None, time_based=True, time_delay=5, boolean_based=True
    ):
        self.requester = requester
        self.payloads = payloads
        self.on_batch = on_batch
        self.on_finding = on_finding
        self.time_based = time_based
        self.time_delay = max(2, int(time_delay))
        self.boolean_based = boolean_based
        self._grouped = {}

    def _detect_db_error(self, body_lower):
        for db_name, signatures in self.DB_ERRORS.items():
            for sig in signatures:
                if sig in body_lower:
                    return db_name
        return None

    def _is_functional_payload(self, payload):
        low = (payload or "").strip().lower()
        if low in ("'", '"', "')", '")'):
            return False
        return any(m in low for m in self.TAUTOLOGY_OR_BYPASS_MARKERS)

    @staticmethod
    def _score_to_severity(score):
        if score >= 120:
            return "Critical"
        if score >= 90:
            return "High"
        if score >= 45:
            return "Medium"
        return "Low"

    def _record(self, path_key, location, payload, score, reason, status_codes, url, vuln_label="SQL Injection"):
        key = ("SQLi", path_key, location)
        severity = self._score_to_severity(score)
        is_new = key not in self._grouped
        upgraded = False

        if is_new:
            self._grouped[key] = {
                "type": vuln_label,
                "endpoint": path_key,
                "location": location,
                "payload": payload,
                "best_score": score,
                "status_codes": set(status_codes),
                "reason": reason,
                "sample_url": url,
            }
        else:
            entry = self._grouped[key]
            entry["status_codes"].update(status_codes)
            if score >= entry["best_score"]:
                old_severity = self._score_to_severity(entry["best_score"])
                entry.update(
                    type=vuln_label,
                    payload=payload,
                    best_score=score,
                    reason=reason,
                    sample_url=url,
                )
                upgraded = old_severity != severity

        if (is_new or upgraded) and self.on_finding:
            self.on_finding(
                {
                    "type": vuln_label,
                    "endpoint": path_key,
                    "location": location,
                    "payload": payload,
                    "url": url,
                    "severity": severity,
                    "reason": reason,
                    "upgraded": upgraded,
                }
            )

    def _add_hit(self, path_key, location, payload, resp, baseline_len, url):
        body = resp.text or ""
        body_lower = body.lower()
        db_match = self._detect_db_error(body_lower)
        len_diff = abs(len(body) - baseline_len)
        is_500 = resp.status_code >= 500
        is_200 = resp.status_code == 200
        functional = self._is_functional_payload(payload)

        reasons = []
        score = 0
        vuln_label = "SQL Injection (Error-Based)"

        if db_match:
            reasons.append(f"DB error ({db_match})")
            score += 120

        if functional and is_200 and len_diff > 100:
            reasons.append(f"SQL bypass / response diff ({len_diff} chars)")
            score += 90 + min(40, len_diff // 100)
            if not db_match:
                vuln_label = "SQL Injection (Boolean/Bypass)"
        elif functional and len_diff > 500:
            reasons.append(f"length diff ({len_diff} chars)")
            score += 60 + min(30, len_diff // 100)
        elif len_diff > 500 and not is_500:
            reasons.append(f"length diff ({len_diff} chars)")
            score += 45 + min(25, len_diff // 100)

        if is_500:
            reasons.append(f"HTTP {resp.status_code}")
            score += 20 if not functional else 35

        if not reasons:
            return

        self._record(path_key, location, payload, score, ", ".join(reasons), {resp.status_code}, url, vuln_label=vuln_label)

    def _is_already_critical(self, path_key, location):
        entry = self._grouped.get(("SQLi", path_key, location))
        return bool(entry and entry["best_score"] >= 120)

    def _check_boolean_pair_tasks(self, true_task, false_task, path_key, location, base_url_for_report):
        if not self.boolean_based or self._is_already_critical(path_key, location):
            return
        true_resp, false_resp = self.requester.map_send([true_task, false_task])
        if isinstance(true_resp, dict) or isinstance(false_resp, dict):
            return
        if true_resp.status_code != false_resp.status_code:
            return
        true_len = len(true_resp.text or "")
        false_len = len(false_resp.text or "")
        diff = abs(true_len - false_len)
        if diff > 30:
            self._record(
                path_key,
                location,
                self.BOOLEAN_TRUE_PAYLOAD,
                95 + min(25, diff // 50),
                f"Boolean-based blind: TRUE/FALSE condition pair produced different responses ({diff} chars)",
                {true_resp.status_code},
                base_url_for_report,
                vuln_label="SQL Injection (Boolean-Based Blind)",
            )

    def _check_time_based(self, send_timed_fn, path_key, location, base_url_for_report):
        if not self.time_based or self._is_already_critical(path_key, location):
            return

        baseline_resp, baseline_time = send_timed_fn(None)
        if baseline_time is None:
            return

        threshold = self.time_delay * 0.8

        for template in self.TIME_BASED_PAYLOADS:
            payload = template.format(d=self.time_delay)
            resp, elapsed = send_timed_fn(payload)
            if elapsed is None:
                continue
            if (elapsed - baseline_time) < threshold:
                continue

            confirm_delay = self.time_delay * 2
            confirm_payload = template.format(d=confirm_delay)
            confirm_resp, confirm_elapsed = send_timed_fn(confirm_payload)
            if confirm_elapsed is None:
                continue
            if (confirm_elapsed - baseline_time) >= confirm_delay * 0.8:
                self._record(
                    path_key,
                    location,
                    payload,
                    130,
                    f"Time-based blind SQLi: response delayed ~{elapsed - baseline_time:.1f}s with SLEEP({self.time_delay}), "
                    f"confirmed with SLEEP({confirm_delay}) (~{confirm_elapsed - baseline_time:.1f}s)",
                    {200},
                    base_url_for_report,
                    vuln_label="SQL Injection (Time-Based Blind)",
                )
                return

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

            def build_url(payload_value):
                mutated = query_params.copy()
                mutated[param] = f"{query_params[param]}{payload_value}" if payload_value else query_params[param]
                return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(mutated), parts.fragment))

            tasks = []
            meta = []
            for payload in self.payloads:
                target_url = build_url(payload)
                tasks.append((method, target_url, None, None))
                meta.append((payload, target_url))

            responses = self.requester.map_send(tasks)
            if self.on_batch:
                self.on_batch(len(tasks), f"SQLi {path_key} [{param}]")

            for (payload, target_url), resp in zip(meta, responses):
                if isinstance(resp, dict) and "error" in resp:
                    continue
                self._add_hit(path_key, location, payload, resp, baseline_len, target_url)

            self._check_boolean_pair_tasks(
                (method, build_url(self.BOOLEAN_TRUE_PAYLOAD), None, None),
                (method, build_url(self.BOOLEAN_FALSE_PAYLOAD), None, None),
                path_key,
                location,
                build_url(self.BOOLEAN_TRUE_PAYLOAD),
            )

            def timed_fn(payload_value):
                return self.requester.timed_send(method, build_url(payload_value))

            self._check_time_based(timed_fn, path_key, location, build_url(""))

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
        method = form["method"]
        path_key = f"{method} {urlsplit(action_url).path or '/'}"
        base_inputs = form["inputs"]
        has_dynamic = bool(form.get("dynamic_fields"))

        def send_with(field_name, value):
            mutated = base_inputs.copy()
            mutated[field_name] = value
            if has_dynamic:
                mutated.update(self._refresh_dynamic_values(form))
            if method == "POST":
                return self.requester.send("POST", action_url, None, mutated)
            return self.requester.send("GET", action_url, mutated, None)

        baseline_resp = send_with(next(iter(base_inputs)), next(iter(base_inputs.values()))) if base_inputs else None
        baseline_len = len(baseline_resp.text) if baseline_resp and not isinstance(baseline_resp, dict) else 0

        for field_name in base_inputs:
            if field_name in (form.get("dynamic_fields") or []):
                continue
            location = f"form:{field_name}"
            base_val = base_inputs[field_name]

            if has_dynamic:
                for payload in self.payloads:
                    resp = send_with(field_name, f"{base_val}{payload}")
                    if not isinstance(resp, dict):
                        self._add_hit(path_key, location, payload, resp, baseline_len, action_url)
                    if self._is_already_critical(path_key, location):
                        break
                if self.on_batch:
                    self.on_batch(len(self.payloads), f"SQLi {path_key} [{field_name}]")
            else:
                tasks = []
                meta = []
                for payload in self.payloads:
                    mutated = base_inputs.copy()
                    mutated[field_name] = f"{base_val}{payload}"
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

            if not self._is_already_critical(path_key, location):
                if has_dynamic:
                    if self.boolean_based:
                        true_resp = send_with(field_name, f"{base_val}{self.BOOLEAN_TRUE_PAYLOAD}")
                        false_resp = send_with(field_name, f"{base_val}{self.BOOLEAN_FALSE_PAYLOAD}")
                        if not isinstance(true_resp, dict) and not isinstance(false_resp, dict):
                            if true_resp.status_code == false_resp.status_code:
                                diff = abs(len(true_resp.text or "") - len(false_resp.text or ""))
                                if diff > 30:
                                    self._record(
                                        path_key,
                                        location,
                                        self.BOOLEAN_TRUE_PAYLOAD,
                                        95 + min(25, diff // 50),
                                        f"Boolean-based blind: TRUE/FALSE condition pair produced different responses ({diff} chars)",
                                        {true_resp.status_code},
                                        action_url,
                                        vuln_label="SQL Injection (Boolean-Based Blind)",
                                    )
                else:
                    m_true = base_inputs.copy()
                    m_true[field_name] = f"{base_val}{self.BOOLEAN_TRUE_PAYLOAD}"
                    m_false = base_inputs.copy()
                    m_false[field_name] = f"{base_val}{self.BOOLEAN_FALSE_PAYLOAD}"
                    t_task = ("POST", action_url, None, m_true) if method == "POST" else ("GET", action_url, m_true, None)
                    f_task = ("POST", action_url, None, m_false) if method == "POST" else ("GET", action_url, m_false, None)
                    self._check_boolean_pair_tasks(t_task, f_task, path_key, location, action_url)

            def timed_fn(payload_value, fn=field_name, bv=base_val):
                start_val = f"{bv}{payload_value}" if payload_value else bv
                full_mutated = base_inputs.copy()
                full_mutated[fn] = start_val
                if has_dynamic:
                    full_mutated.update(self._refresh_dynamic_values(form))
                if method == "POST":
                    return self.requester.timed_send("POST", action_url, None, full_mutated)
                return self.requester.timed_send("GET", action_url, full_mutated, None)

            self._check_time_based(timed_fn, path_key, location, action_url)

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
                    "severity": self._score_to_severity(item["best_score"]),
                }
            )
        return out
