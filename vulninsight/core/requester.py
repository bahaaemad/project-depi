import threading
import time
from concurrent.futures import ThreadPoolExecutor

import requests
from requests.adapters import HTTPAdapter


class HttpRequester:
    """
    High-throughput HTTP client with persistent TCP/TLS connection pooling,
    thread-local sessions, optional TLS bypass, and rate limiting.
    """

    def __init__(self, timeout=5, headers=None, cookies=None, threads=20, verify=True, delay=0.0):
        self.timeout = timeout
        self.threads = max(1, int(threads))
        self.verify = verify
        self.delay = max(0.0, float(delay))
        self._base_headers = {"User-Agent": "VulnInsight/4.0 (Linux)"}
        if headers:
            self._base_headers.update(headers)
        self._base_cookies = dict(cookies) if cookies else {}
        self._local = threading.local()

        if not verify:
            try:
                import urllib3
                urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
            except Exception:
                pass

    def _get_session(self):
        sess = getattr(self._local, "session", None)
        if sess is None:
            sess = requests.Session()
            sess.verify = self.verify
            sess.headers.update(self._base_headers)
            if self._base_cookies:
                sess.cookies.update(self._base_cookies)
            adapter = HTTPAdapter(pool_connections=self.threads, pool_maxsize=self.threads, max_retries=0)
            sess.mount("http://", adapter)
            sess.mount("https://", adapter)
            self._local.session = sess
        return sess

    def send(self, method, url, params=None, data=None, timeout=None, allow_redirects=True):
        method = method.upper()
        sess = self._get_session()
        try:
            if method == "POST":
                return sess.post(
                    url,
                    params=params,
                    data=data,
                    timeout=timeout or self.timeout,
                    allow_redirects=allow_redirects,
                )
            return sess.get(
                url,
                params=params,
                timeout=timeout or self.timeout,
                allow_redirects=allow_redirects,
            )
        except requests.RequestException as exc:
            return {"error": str(exc)}

    def timed_send(self, method, url, params=None, data=None, timeout=None):
        start = time.monotonic()
        resp = self.send(method, url, params=params, data=data, timeout=timeout)
        if isinstance(resp, dict) and "error" in resp:
            return resp, None
        try:
            elapsed = resp.elapsed.total_seconds()
        except Exception:
            elapsed = time.monotonic() - start
        return resp, elapsed

    def map_send(self, tasks):
        if not tasks:
            return []
        if self.delay > 0 or self.threads == 1 or len(tasks) == 1:
            results = []
            for t in tasks:
                results.append(self.send(*t))
                if self.delay > 0:
                    time.sleep(self.delay)
            return results
        workers = min(self.threads, len(tasks))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            return list(pool.map(lambda t: self.send(*t), tasks))
