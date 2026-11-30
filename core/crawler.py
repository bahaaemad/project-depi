from urllib.parse import urljoin, urlsplit, urlunsplit
from bs4 import BeautifulSoup


class SiteCrawler:
    def __init__(self, requester, max_pages=12, max_depth=2, on_progress=None):
        self.requester = requester
        self.max_pages = max_pages
        self.max_depth = max_depth
        self.on_progress = on_progress

    def _same_domain(self, base_url, candidate_url):
        return urlsplit(base_url).netloc == urlsplit(candidate_url).netloc

    def _normalize_url(self, url):
        parts = urlsplit(url)
        return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))

    def _extract_forms(self, page_url, html):
        soup = BeautifulSoup(html, "html.parser")
        forms = []

        for form in soup.find_all("form"):
            action = form.get("action") or page_url
            target_url = urljoin(page_url, action)
            method = (form.get("method") or "GET").upper()
            inputs = {}

            for tag in form.find_all(["input", "textarea", "select"]):
                name = tag.get("name")
                if not name:
                    continue
                input_type = (tag.get("type") or "text").lower()
                if input_type in ("submit", "button", "reset", "file"):
                    continue
                inputs[name] = tag.get("value") or "test"

            if inputs:
                forms.append({
                    "page_url": page_url,
                    "action_url": target_url,
                    "method": method,
                    "inputs": inputs,
                })

        return forms

    def crawl(self, start_url):
        visited = set()
        queue = [(start_url, 0)]
        discovered_urls = []
        discovered_forms = []

        while queue and len(visited) < self.max_pages:
            current_url, depth = queue.pop(0)
            norm_url = self._normalize_url(current_url)

            if norm_url in visited or depth > self.max_depth:
                continue

            visited.add(norm_url)
            discovered_urls.append(current_url)

            if self.on_progress:
                path_display = urlsplit(current_url).path or "/"
                self.on_progress(len(visited), self.max_pages, path_display)

            resp = self.requester.send("GET", current_url)
            if isinstance(resp, dict) and "error" in resp:
                continue

            content_type = (resp.headers.get("Content-Type") or "").lower()
            if "text/html" not in content_type:
                continue

            html = resp.text or ""
            discovered_forms.extend(self._extract_forms(current_url, html))

            if depth < self.max_depth:
                soup = BeautifulSoup(html, "html.parser")
                for link in soup.find_all("a", href=True):
                    full_url = urljoin(current_url, link["href"].strip())
                    parts = urlsplit(full_url)
                    if parts.scheme in ("http", "https") and self._same_domain(start_url, full_url):
                        clean_url = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))
                        if clean_url not in visited:
                            queue.append((full_url, depth + 1))

        return {
            "pages": discovered_urls,
            "forms": discovered_forms,
        }
