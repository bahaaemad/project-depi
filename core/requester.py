from concurrent.futures import ThreadPoolExecutor
import requests


class HttpRequester:
    def __init__(self, timeout=5, headers=None, cookies=None, threads=10):
        self.timeout = timeout
        self.threads = max(1, int(threads))
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "VulnInsight/11.0 (Linux)"
        })
        if headers:
            self.session.headers.update(headers)
        if cookies:
            self.session.cookies.update(cookies)

    def send(self, method, url, params=None, data=None):
        method = method.upper()
        try:
            if method == "POST":
                return self.session.post(url, params=params, data=data, timeout=self.timeout)
            return self.session.get(url, params=params, timeout=self.timeout)
        except requests.RequestException as exc:
            return {"error": str(exc)}

    def map_send(self, tasks):
        if not tasks:
            return []
        if self.threads == 1 or len(tasks) == 1:
            return [self.send(*t) for t in tasks]
        with ThreadPoolExecutor(max_workers=self.threads) as pool:
            return list(pool.map(lambda t: self.send(*t), tasks))
