"""A deliberately-insecure local target, for safely exercising WRAITH end-to-end.

    python scripts/target_lab.py           # serves http://127.0.0.1:8099
    python -m wraith scan http://127.0.0.1:8099 --authorize --intensity active

    # authenticated-scan demo (test creds admin / labpass):
    python -m wraith scan http://127.0.0.1:8099 --authorize --intensity active \
        --login-url http://127.0.0.1:8099/login --login-user admin --login-pass labpass \
        --auth-verify-url http://127.0.0.1:8099/account --auth-verify dashboard

It binds ONLY to 127.0.0.1 and is riddled with on-purpose weaknesses (missing
security headers, reflected input, server-side template evaluation, exposed
/.env and /.git/HEAD, origin-reflecting CORS, flag-less cookies, an alg=none JWT,
Host-header reflection, an exposed OpenAPI spec, and WordPress-ish fingerprints).
Never deploy it. It exists so you can see real findings without touching anything
you don't own.
"""
from __future__ import annotations

import base64
import json
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse


def _b64(d: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(d, separators=(",", ":")).encode()).rstrip(b"=").decode()


# alg=none, no exp — intentionally forgeable
LAB_JWT = _b64({"alg": "none", "typ": "JWT"}) + "." + _b64({"sub": "1001", "role": "admin", "name": "lab"}) + "."

PAGE = f"""<!doctype html><html><head>
<meta name="generator" content="WordPress 6.1">
<title>Acme Lab</title>
<script src="/wp-includes/js/jquery/jquery-1.12.4.min.js"></script>
</head><body>
<h1>Acme Lab</h1>
<p>Intentionally vulnerable target for authorized WRAITH testing.</p>
<form action="/search" method="get"><input name="q" placeholder="search"><button>go</button></form>
<a href="/admin">admin</a> · <a href="/wp-login.php">login</a> · <a href="/search?q=hello">demo</a>
· <a href="/greet?name=friend">greet</a> · <a href="/login">sign in</a>
<!-- session token: {LAB_JWT} -->
</body></html>"""

OPENAPI = json.dumps({
    "openapi": "3.0.0",
    "info": {"title": "Acme Lab API", "version": "1.0"},
    "paths": {
        "/api/users": {"get": {"summary": "list users"}},
        "/api/users/{id}": {"get": {"summary": "get user"}, "delete": {"summary": "delete user"}},
        "/api/admin/config": {"get": {"summary": "read config"}},
    },
})

SSTI_RE = re.compile(r"(?:\{\{|\$\{|#\{|<%=)\s*(\d+)\s*\*\s*(\d+)\s*(?:\}\}|\}|%>)")


def _render_template(value: str) -> str:
    # a toy "template engine" that evaluates simple arithmetic — stands in for an
    # app that unsafely renders user input through Jinja2/Twig/FreeMarker/etc.
    return SSTI_RE.sub(lambda m: str(int(m.group(1)) * int(m.group(2))), value)


class Handler(BaseHTTPRequestHandler):
    server_version = "LabServer/1.0"
    sys_version = "PHP/7.4.3"

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="text/html", extra=None):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Powered-By", "PHP/7.4.3")
        # intentionally reflect Origin (bad CORS)
        origin = self.headers.get("Origin")
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        # intentionally weak cookies (no Secure/HttpOnly/SameSite) + an alg=none JWT
        if self.path == "/":
            self.send_header("Set-Cookie", "session=lab-abc123; Path=/")
            self.send_header("Set-Cookie", f"jwt={LAB_JWT}; Path=/")
        # NOTE: intentionally NO HSTS/CSP/X-Frame-Options/X-Content-Type-Options
        if extra:
            for k, v in extra.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _cookies(self) -> dict:
        raw = self.headers.get("Cookie", "")
        out = {}
        for part in raw.split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                out[k] = v
        return out

    def do_GET(self):
        p = urlparse(self.path)
        path = p.path
        if path == "/":
            # intentionally reflect the (spoofable) Host / X-Forwarded-Host
            host = self.headers.get("X-Forwarded-Host") or self.headers.get("Host", "")
            body = PAGE.replace("</head>", f'<link rel="canonical" href="http://{host}/"></head>')
            return self._send(200, body)
        if path == "/search":
            q = parse_qs(p.query).get("q", [""])[0]
            return self._send(200, f"<html><body>Results for: {q}</body></html>")  # reflected, unencoded
        if path == "/greet":
            name = parse_qs(p.query).get("name", [""])[0]
            # unsafe: user input flows into the template source (SSTI)
            return self._send(200, _render_template(f"<html><body>Hello, {name}!</body></html>"))
        if path == "/openapi.json":
            return self._send(200, OPENAPI, "application/json")
        if path == "/login":
            form = ('<html><body><h2>Sign in</h2>'
                    '<form action="/login" method="post">'
                    '<input type="hidden" name="csrf" value="labcsrf123">'
                    '<input name="username" placeholder="user">'
                    '<input type="password" name="password" placeholder="pass">'
                    '<button>Sign in</button></form></body></html>')
            return self._send(200, form)
        if path == "/account":
            if self._cookies().get("sid") == "authed-xyz":
                return self._send(200, "<html><body><h2>Account dashboard</h2>"
                                       "Secret area: API key sk_live_lab_demo</body></html>")
            return self._send(302, "", extra={"Location": "/login"})
        if path == "/.env":
            return self._send(200, "APP_ENV=production\nDB_PASSWORD=sup3rs3cret\nAPI_KEY=sk_live_demo\n", "text/plain")
        if path == "/.git/HEAD":
            return self._send(200, "ref: refs/heads/main\n", "text/plain")
        if path == "/wp-json/wp/v2/users":
            return self._send(200, '[{"id":1,"slug":"admin"},{"id":2,"slug":"editor"}]', "application/json")
        if path == "/robots.txt":
            return self._send(200, "User-agent: *\nDisallow: /admin\nDisallow: /secret-backup\n", "text/plain")
        if path in ("/admin", "/wp-login.php"):
            return self._send(200, "<html><body>Restricted area</body></html>")
        return self._send(404, "<html><title>404 Not Found</title><body>not found</body></html>")

    def do_POST(self):
        if self.path.startswith("/xmlrpc.php"):
            return self._send(200, "<methodResponse><params></params></methodResponse>", "text/xml")
        if self.path.rstrip("/") == "/login":
            length = int(self.headers.get("Content-Length", "0") or "0")
            fields = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
            user = fields.get("username", [""])[0]
            pw = fields.get("password", [""])[0]
            if user == "admin" and pw == "labpass":
                return self._send(200, "<html><body>Welcome back, admin. Redirecting to your dashboard.</body></html>",
                                  extra={"Set-Cookie": "sid=authed-xyz; Path=/"})
            return self._send(200, "<html><body>Invalid credentials. "
                                   '<input type="password" name="password"></body></html>')
        return self._send(404, "nope")

    def do_OPTIONS(self):
        return self._send(200, "", extra={"Allow": "GET, POST, OPTIONS, TRACE, PUT"})


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8099
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"[lab] intentionally-vulnerable target on http://127.0.0.1:{port}  (Ctrl+C to stop)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.shutdown()


if __name__ == "__main__":
    main()
