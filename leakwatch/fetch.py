"""HTTP client. Reads listing pages and feeds only; refuses anything that looks like a file."""
from urllib.parse import urljoin, urlsplit

import requests

from .config import is_onion

MAX_BYTES = {"html": 3_000_000, "rss": 5_000_000, "hibp": 20_000_000, "victims": 100_000_000}
CONTENT_TYPES = {
    "html": ("text/html", "application/xhtml+xml"),
    "rss": ("application/rss+xml", "application/atom+xml", "application/xml", "text/xml"),
    "hibp": ("application/json",),
    "victims": ("application/json",),
}


class FetchError(Exception):
    def __init__(self, message, retry_after=None):
        super().__init__(message)
        self.retry_after = retry_after


def _site(url):
    host = (urlsplit(url).hostname or "").lower()
    return host.removeprefix("www.")


class Fetcher:
    def __init__(self, tor_proxy):
        self.direct = requests.Session()
        self.tor = requests.Session()
        self.tor.trust_env = False  # never let system proxy settings bypass Tor
        # socks5h resolves names inside Tor, so onion lookups never reach local DNS
        self.tor.proxies = {"http": f"socks5h://{tor_proxy}", "https": f"socks5h://{tor_proxy}"}
        for s in (self.direct, self.tor):
            s.headers["User-Agent"] = "leakwatch/1.0"

    def get(self, url, kind, via_tor=False):
        via_tor = via_tor or is_onion(url)
        session = self.tor if via_tor else self.direct
        start = url
        for _ in range(4):
            try:
                r = session.get(url, stream=True, allow_redirects=False, timeout=(30, 90))
            except requests.RequestException as e:
                hint = " (is Tor running?)" if via_tor else ""
                raise FetchError(f"connection failed{hint}: {type(e).__name__}")
            with r:
                if r.is_redirect:
                    url = urljoin(url, r.headers["Location"])
                    if _site(url) != _site(start) or urlsplit(url).scheme not in ("http", "https"):
                        raise FetchError("redirected to a different site; update the url if that is expected")
                    continue
                if r.status_code == 429:
                    wait = r.headers.get("Retry-After", "")
                    raise FetchError("rate limited by the source", int(wait) if wait.isdigit() else 1800)
                if r.status_code != 200:
                    raise FetchError(f"HTTP {r.status_code}")
                ctype = r.headers.get("Content-Type", "").split(";")[0].strip().lower()
                if ctype not in CONTENT_TYPES[kind]:
                    raise FetchError(f"refused content type '{ctype or 'unknown'}' for a {kind} source")
                body = bytearray()
                try:
                    for chunk in r.iter_content(65536):
                        body += chunk
                        if len(body) > MAX_BYTES[kind]:
                            raise FetchError("page is larger than the size limit")
                except requests.RequestException as e:
                    raise FetchError(f"download interrupted: {type(e).__name__}")
                return bytes(body)
        raise FetchError("too many redirects")

    def tor_status(self):
        try:
            data = self.tor.get("https://check.torproject.org/api/ip", timeout=60).json()
        except (requests.RequestException, ValueError) as e:
            return False, type(e).__name__
        return bool(data.get("IsTor")), "connected through Tor" if data.get("IsTor") else "proxy is not Tor"
