"""Pure-Python probing layer — zero external binaries required.

Everything that touches the network goes through :class:`HttpClient`, which:
  * parses the URL into a Target and resolves its IP (cached),
  * calls ``ScopeGuard.check(target, intensity)`` BEFORE any socket is opened,
  * applies a global token-bucket rate limit,
  * records the request in the audit log and emits a ``net.request`` event,
  * never verifies TLS at the transport layer (we *inspect* bad certs and report
    them instead of failing) — certificate problems surface as findings.

This gives WRAITH a genuinely useful baseline (header/TLS/exposure/CORS/cookie
analysis, crawling, fingerprinting) on any machine, with the heavy OSS tools in
``external.py`` layering on when installed.
"""
from __future__ import annotations

import socket
import ssl
import threading
import time
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Optional
from urllib.parse import urljoin, urlsplit

from ..core.events import REQUEST, Event
from ..core.models import Intensity, Target

try:  # optional, nicer HTTP
    import requests  # type: ignore
    try:
        from urllib3.exceptions import InsecureRequestWarning  # type: ignore
        requests.packages.urllib3.disable_warnings(InsecureRequestWarning)  # type: ignore
    except Exception:
        pass
    _HAS_REQUESTS = True
except Exception:  # pragma: no cover
    requests = None  # type: ignore
    _HAS_REQUESTS = False

try:  # optional, richer certificate parsing
    from cryptography import x509  # type: ignore
    from cryptography.hazmat.backends import default_backend  # type: ignore
    _HAS_CRYPTO = True
except Exception:  # pragma: no cover
    _HAS_CRYPTO = False


# ---------------------------------------------------------------------------
# rate limiting
# ---------------------------------------------------------------------------
class RateLimiter:
    """Simple thread-safe token bucket."""

    def __init__(self, rps: float, burst: Optional[int] = None) -> None:
        self.rate = max(0.1, float(rps))
        self.capacity = burst if burst is not None else max(1, int(self.rate))
        self.tokens = float(self.capacity)
        self.updated = time.monotonic()
        self._lock = threading.Lock()

    def acquire(self) -> None:
        while True:
            with self._lock:
                now = time.monotonic()
                self.tokens = min(self.capacity, self.tokens + (now - self.updated) * self.rate)
                self.updated = now
                if self.tokens >= 1.0:
                    self.tokens -= 1.0
                    return
                wait = (1.0 - self.tokens) / self.rate
            time.sleep(min(wait, 1.0))


# ---------------------------------------------------------------------------
# response container
# ---------------------------------------------------------------------------
@dataclass
class HttpResponse:
    ok: bool
    status: int = 0
    reason: str = ""
    url: str = ""
    method: str = "GET"
    headers: dict = field(default_factory=dict)
    body: str = ""
    raw_len: int = 0
    elapsed: float = 0.0
    redirects: list = field(default_factory=list)
    tls: Optional[dict] = None
    error: Optional[str] = None

    def header(self, name: str, default: str = "") -> str:
        name = name.lower()
        for k, v in self.headers.items():
            if k.lower() == name:
                return v
        return default

    def has_header(self, name: str) -> bool:
        return any(k.lower() == name.lower() for k in self.headers)


# ---------------------------------------------------------------------------
# TLS inspection
# ---------------------------------------------------------------------------
def inspect_tls(host: str, port: int = 443, timeout: float = 6.0,
                server_hostname: Optional[str] = None) -> dict:
    info: dict = {"host": host, "port": port, "verify_ok": False, "error": None}
    server_hostname = server_hostname or host
    der: Optional[bytes] = None

    # Pass 1: verified handshake (tells us whether a normal browser is happy).
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=server_hostname) as ss:
                info["verify_ok"] = True
                info["protocol"] = ss.version()
                cipher = ss.cipher()
                if cipher:
                    info["cipher"] = cipher[0]
                    info["cipher_bits"] = cipher[2]
                der = ss.getpeercert(binary_form=True)
    except ssl.SSLCertVerificationError as exc:
        info["error"] = f"certificate verification failed: {exc.verify_message or exc}"
    except Exception as exc:  # timeout, refused, handshake failure...
        info["error"] = str(exc)

    # Pass 2: unverified handshake to still capture protocol/cipher/cert.
    if der is None or "protocol" not in info:
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=server_hostname) as ss:
                    info.setdefault("protocol", ss.version())
                    cipher = ss.cipher()
                    if cipher:
                        info.setdefault("cipher", cipher[0])
                        info.setdefault("cipher_bits", cipher[2])
                    der = der or ss.getpeercert(binary_form=True)
        except Exception as exc:
            info.setdefault("error", str(exc))

    if der and _HAS_CRYPTO:
        try:
            cert = x509.load_der_x509_certificate(der, default_backend())
            info["subject"] = cert.subject.rfc4514_string()
            info["issuer"] = cert.issuer.rfc4514_string()
            info["self_signed"] = cert.subject == cert.issuer
            not_after = cert.not_valid_after_utc if hasattr(cert, "not_valid_after_utc") else cert.not_valid_after
            not_before = cert.not_valid_before_utc if hasattr(cert, "not_valid_before_utc") else cert.not_valid_before
            info["not_after"] = not_after.isoformat()
            info["not_before"] = not_before.isoformat()
            try:
                remaining = not_after.timestamp() - time.time()
                info["days_left"] = int(remaining // 86400)
                info["expired"] = remaining < 0
            except Exception:
                pass
            try:
                ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
                info["sans"] = ext.value.get_values_for_type(x509.DNSName)
            except Exception:
                info["sans"] = []
        except Exception:
            pass
    return info


# ---------------------------------------------------------------------------
# HTTP client
# ---------------------------------------------------------------------------
class HttpClient:
    def __init__(self, config, scope, audit, bus) -> None:
        self.config = config
        self.scope = scope
        self.audit = audit
        self.bus = bus
        self.limiter = RateLimiter(config.rps)
        self._dns_cache: dict = {}
        self._tls_cache: dict = {}
        self._lock = threading.Lock()
        self.session = requests.Session() if _HAS_REQUESTS else None
        # auth material applied to every outbound request (set by core.authn)
        self.auth_headers: dict = {}
        self.static_cookie: str = ""
        self.authenticated: bool = False

    # -- authentication ------------------------------------------------------
    def apply_bearer(self, token: str) -> None:
        self.auth_headers["Authorization"] = f"Bearer {token}"
        self.authenticated = True

    def apply_basic(self, username: str, password: str) -> None:
        import base64
        raw = f"{username}:{password}".encode()
        self.auth_headers["Authorization"] = "Basic " + base64.b64encode(raw).decode()
        self.authenticated = True

    def apply_header(self, name: str, value: str) -> None:
        self.auth_headers[name] = value
        self.authenticated = True

    def apply_cookie(self, cookie: str) -> None:
        # merge onto any previously-set cookie string
        self.static_cookie = (self.static_cookie + "; " + cookie).strip("; ") if self.static_cookie else cookie
        self.authenticated = True

    # -- dns -----------------------------------------------------------------
    def resolve(self, host: str) -> Optional[str]:
        with self._lock:
            if host in self._dns_cache:
                return self._dns_cache[host]
        ip = None
        try:
            ip = socket.gethostbyname(host)
        except Exception:
            ip = None
        with self._lock:
            self._dns_cache[host] = ip
        return ip

    def tls_for(self, target: Target) -> Optional[dict]:
        if target.scheme != "https":
            return None
        key = f"{target.host}:{target.port}"
        with self._lock:
            if key in self._tls_cache:
                return self._tls_cache[key]
        info = inspect_tls(target.host, target.port, self.config.connect_timeout)
        with self._lock:
            self._tls_cache[key] = info
        return info

    # -- core request --------------------------------------------------------
    def request(self, method: str, url: str, intensity: Intensity = Intensity.SAFE,
                headers: Optional[dict] = None, data=None,
                allow_redirects: Optional[bool] = None,
                timeout: Optional[float] = None) -> HttpResponse:
        target = Target.parse(url)
        target.ip = self.resolve(target.host)

        # ---- the gate: nothing leaves the process without passing this ----
        self.scope.check(target, intensity)

        self.limiter.acquire()
        hdrs = {"User-Agent": self.config.user_agent, "Accept": "*/*"}
        hdrs.update(self.config.extra_headers or {})
        hdrs.update(self.auth_headers or {})          # auth tokens/headers
        if self.static_cookie:
            hdrs.setdefault("Cookie", self.static_cookie)
        if headers:
            hdrs.update(headers)                       # per-call headers win
        follow = self.config.follow_redirects if allow_redirects is None else allow_redirects
        to = timeout or self.config.timeout

        self.audit.record("request", method=method, url=url, host=target.host,
                          ip=target.ip, intensity=intensity.name)
        self.bus.emit(Event(REQUEST, {"method": method, "url": url,
                                      "host": target.host, "ip": target.ip}))

        started = time.time()
        if _HAS_REQUESTS:
            resp = self._request_requests(method, url, hdrs, data, follow, to)
        else:
            resp = self._request_urllib(method, url, hdrs, data, follow, to)
        resp.elapsed = round(time.time() - started, 3)
        resp.method = method
        if target.scheme == "https" and resp.tls is None:
            resp.tls = self.tls_for(target)
        return resp

    def get(self, url, **kw) -> HttpResponse:
        return self.request("GET", url, **kw)

    def head(self, url, **kw) -> HttpResponse:
        return self.request("HEAD", url, **kw)

    def options(self, url, **kw) -> HttpResponse:
        return self.request("OPTIONS", url, **kw)

    def post(self, url, **kw) -> HttpResponse:
        return self.request("POST", url, **kw)

    # -- backends ------------------------------------------------------------
    def _request_requests(self, method, url, hdrs, data, follow, to) -> HttpResponse:
        try:
            r = self.session.request(
                method, url, headers=hdrs, data=data, timeout=(self.config.connect_timeout, to),
                allow_redirects=follow, verify=self.config.verify_tls, stream=True,
            )
            chunks, total = [], 0
            for chunk in r.iter_content(8192):
                chunks.append(chunk)
                total += len(chunk)
                if total >= self.config.max_body_bytes:
                    break
            raw = b"".join(chunks)
            enc = r.encoding or "utf-8"
            try:
                body = raw.decode(enc, "replace")
            except (LookupError, TypeError):
                body = raw.decode("utf-8", "replace")
            r.close()
            return HttpResponse(
                ok=True, status=r.status_code, reason=r.reason or "", url=r.url,
                headers=dict(r.headers), body=body, raw_len=total,
                redirects=[h.url for h in r.history],
            )
        except Exception as exc:
            return HttpResponse(ok=False, url=url, error=f"{type(exc).__name__}: {exc}")

    def _request_urllib(self, method, url, hdrs, data, follow, to) -> HttpResponse:
        import urllib.error
        import urllib.request

        redirects: list = []

        class _Redir(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                redirects.append(newurl)
                if not follow:
                    return None
                return super().redirect_request(req, fp, code, msg, headers, newurl)

        ctx = ssl.create_default_context()
        if not self.config.verify_tls:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        opener = urllib.request.build_opener(_Redir, urllib.request.HTTPSHandler(context=ctx))
        body_bytes = data if isinstance(data, (bytes, type(None))) else str(data).encode()
        req = urllib.request.Request(url, data=body_bytes, headers=hdrs, method=method)
        try:
            with opener.open(req, timeout=to) as resp:
                raw = resp.read(self.config.max_body_bytes)
                return HttpResponse(
                    ok=True, status=resp.status, reason=getattr(resp, "reason", ""),
                    url=resp.geturl(), headers=dict(resp.headers.items()),
                    body=raw.decode("utf-8", "replace"), raw_len=len(raw), redirects=redirects,
                )
        except urllib.error.HTTPError as exc:
            raw = b""
            try:
                raw = exc.read(self.config.max_body_bytes)
            except Exception:
                pass
            return HttpResponse(
                ok=True, status=exc.code, reason=str(exc.reason),
                url=url, headers=dict(exc.headers.items()) if exc.headers else {},
                body=raw.decode("utf-8", "replace"), raw_len=len(raw), redirects=redirects,
            )
        except Exception as exc:
            return HttpResponse(ok=False, url=url, error=f"{type(exc).__name__}: {exc}")


# ---------------------------------------------------------------------------
# lightweight HTML parsing + crawler
# ---------------------------------------------------------------------------
class _LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list = []
        self.forms: list = []
        self.scripts: list = []
        self._form: Optional[dict] = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "link" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "script" and a.get("src"):
            self.scripts.append(a["src"])
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "method": (a.get("method") or "get").lower(), "inputs": []}
        elif tag in ("input", "textarea", "select") and self._form is not None:
            self._form["inputs"].append({"name": a.get("name", ""), "type": a.get("type", "text")})

    def handle_endtag(self, tag):
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None


def parse_html(html: str) -> _LinkParser:
    p = _LinkParser()
    try:
        p.feed(html)
    except Exception:
        pass
    return p


class Crawler:
    """Same-origin BFS crawler. Stays on the seed host (which is already in
    scope) and is bounded by max_pages / max_depth and the shared rate limit."""

    def __init__(self, client: HttpClient, config) -> None:
        self.client = client
        self.config = config

    def crawl(self, seed: Target) -> dict:
        from collections import deque

        seen: set = set()
        pages: list = []
        forms: list = []
        scripts: set = set()
        base = seed.origin
        queue = deque([(seed.url, 0)])
        seen.add(seed.url.rstrip("/"))

        while queue and len(pages) < self.config.max_crawl_pages:
            url, depth = queue.popleft()
            resp = self.client.get(url, intensity=Intensity.SAFE)
            if not resp.ok or not resp.body:
                continue
            ctype = resp.header("content-type")
            pages.append({"url": url, "status": resp.status, "content_type": ctype, "len": resp.raw_len})
            if "html" not in ctype.lower():
                continue
            parsed = parse_html(resp.body)
            for s in parsed.scripts:
                scripts.add(urljoin(url, s))
            for f in parsed.forms:
                f["page"] = url
                f["resolved_action"] = urljoin(url, f.get("action") or url)
                forms.append(f)
            if depth >= self.config.max_crawl_depth:
                continue
            for href in parsed.links:
                nxt = urljoin(url, href)
                sp = urlsplit(nxt)
                if sp.scheme not in ("http", "https"):
                    continue
                if f"{sp.scheme}://{sp.netloc}" != base:
                    continue  # stay same-origin (and therefore in-scope)
                norm = nxt.split("#")[0].rstrip("/")
                if norm in seen:
                    continue
                seen.add(norm)
                queue.append((nxt, depth + 1))

        return {"pages": pages, "forms": forms, "scripts": sorted(scripts)}
