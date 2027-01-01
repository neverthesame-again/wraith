"""Native (pure-Python) security checks — the always-available DAST engine.

Each check is ``fn(ctx, target) -> list[Finding]``. They use ``ctx.http`` (which
enforces scope on every request). Checks that need to touch the app in an active
way issue their requests at ``Intensity.ACTIVE``; if the target isn't authorized
for active testing the request raises and the attacker worker records the module
as skipped — so these can never run intrusively without authorization.

All checks are standard, well-known DAST probes appropriate for assessing your
own application. Weaponised exploitation is delegated to external tools.
"""
from __future__ import annotations

import base64
import json
import re
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from ..core.models import Finding, Intensity, Severity, Target
from .wordlists import COMMON_PATHS, SENSITIVE_FILES

MARKER = "wr41thprobe"
# distinctive SSTI probe: 1337*7 == 9359 is rare enough to avoid coincidence
SSTI_PAYLOAD = "wrz${1337*7}{{1337*7}}<%=1337*7%>#{1337*7}"
SSTI_EXPECT = "9359"


def _f(title, severity, category, target, **kw) -> Finding:
    return Finding(title=title, severity=severity, category=category, target=target, **kw)


# ---------------------------------------------------------------------------
# transport / headers
# ---------------------------------------------------------------------------
def check_security_headers(ctx, target: Target) -> list:
    out: list = []
    r = ctx.http.get(target.url, intensity=Intensity.SAFE)
    if not r.ok:
        return out
    tgt = r.url or target.url
    is_https = tgt.startswith("https")

    def missing(name):
        return not r.has_header(name)

    if is_https and missing("strict-transport-security"):
        out.append(_f("Missing HSTS header", Severity.MEDIUM, "transport", tgt,
                      description="Strict-Transport-Security is not set; clients may be downgraded to HTTP (SSL-strip).",
                      recommendation="Add 'Strict-Transport-Security: max-age=63072000; includeSubDomains; preload'.",
                      cwe="CWE-319", owasp="A05:2021 Security Misconfiguration",
                      references=["https://owasp.org/www-project-secure-headers/#http-strict-transport-security"],
                      confidence="high", evidence="no Strict-Transport-Security response header"))

    if missing("content-security-policy"):
        out.append(_f("Missing Content-Security-Policy", Severity.MEDIUM, "headers", tgt,
                      description="No CSP; the app relies entirely on output encoding to prevent XSS and resource injection.",
                      recommendation="Define a restrictive CSP (ideally nonce-based) and iterate it to report-only first.",
                      cwe="CWE-1021", owasp="A05:2021 Security Misconfiguration",
                      references=["https://owasp.org/www-project-secure-headers/#content-security-policy"],
                      confidence="high", evidence="no Content-Security-Policy response header"))
    else:
        csp = r.header("content-security-policy")
        if "unsafe-inline" in csp or "unsafe-eval" in csp:
            out.append(_f("Weak Content-Security-Policy", Severity.LOW, "headers", tgt,
                          description="CSP allows 'unsafe-inline'/'unsafe-eval', which largely defeats its XSS protection.",
                          recommendation="Remove unsafe-inline/unsafe-eval; move to nonces or hashes.",
                          evidence=csp[:200], confidence="high"))

    xfo = r.header("x-frame-options")
    csp = r.header("content-security-policy")
    if not xfo and "frame-ancestors" not in csp:
        out.append(_f("Clickjacking: no frame protection", Severity.MEDIUM, "headers", tgt,
                      description="Neither X-Frame-Options nor CSP frame-ancestors is set; the page can be framed for clickjacking.",
                      recommendation="Set 'X-Frame-Options: DENY' (or SAMEORIGIN) and CSP 'frame-ancestors'.",
                      cwe="CWE-1021", owasp="A05:2021 Security Misconfiguration",
                      confidence="high", evidence="no X-Frame-Options and no frame-ancestors"))

    if missing("x-content-type-options"):
        out.append(_f("Missing X-Content-Type-Options", Severity.LOW, "headers", tgt,
                      recommendation="Set 'X-Content-Type-Options: nosniff'.",
                      description="MIME sniffing is not disabled.", confidence="high",
                      evidence="no X-Content-Type-Options header"))
    if missing("referrer-policy"):
        out.append(_f("Missing Referrer-Policy", Severity.LOW, "headers", tgt,
                      recommendation="Set e.g. 'Referrer-Policy: strict-origin-when-cross-origin'.",
                      description="Full URLs may leak to third parties via the Referer header.", confidence="high"))
    if missing("permissions-policy") and missing("feature-policy"):
        out.append(_f("Missing Permissions-Policy", Severity.INFO, "headers", tgt,
                      recommendation="Restrict powerful features with a Permissions-Policy header.",
                      confidence="high"))
    return out


def check_cookies(ctx, target: Target) -> list:
    out: list = []
    r = ctx.http.get(target.url, intensity=Intensity.SAFE)
    if not r.ok:
        return out
    cookies = [v for k, v in r.headers.items() if k.lower() == "set-cookie"]
    # requests collapses multiple Set-Cookie into one comma-joined header; split heuristically
    raw = "\n".join(cookies)
    is_https = (r.url or target.url).startswith("https")
    for ck in re.split(r",(?=[^;]+?=)|\n", raw):
        ck = ck.strip()
        if "=" not in ck:
            continue
        name = ck.split("=", 1)[0]
        low = ck.lower()
        issues = []
        if is_https and "secure" not in low:
            issues.append("no Secure flag")
        if "httponly" not in low:
            issues.append("no HttpOnly flag")
        if "samesite" not in low:
            issues.append("no SameSite attribute")
        if issues:
            sev = Severity.MEDIUM if ("no HttpOnly flag" in issues or "no Secure flag" in issues) else Severity.LOW
            out.append(_f(f"Insecure cookie attributes: {name}", sev, "session", r.url or target.url,
                          description="Cookie set without full protective attributes: " + ", ".join(issues),
                          recommendation="Set Secure, HttpOnly and SameSite (Lax/Strict) on session cookies.",
                          cwe="CWE-614", evidence=ck[:160], confidence="high"))
    return out


def check_tls(ctx, target: Target) -> list:
    out: list = []
    if target.scheme != "https":
        # does an https version exist?
        https = Target.parse("https://" + target.host + target.path)
        if ctx.scope.in_scope(https):
            probe = ctx.http.get(https.url, intensity=Intensity.SAFE)
            if probe.ok:
                out.append(_f("Service reachable over plaintext HTTP", Severity.MEDIUM, "transport", target.url,
                              description="The app is served over HTTP; traffic can be read or modified in transit.",
                              recommendation="Redirect all HTTP to HTTPS and enable HSTS.", cwe="CWE-319", confidence="high"))
        return out
    tls = ctx.http.tls_for(target)
    if not tls:
        return out
    ev = f"protocol={tls.get('protocol')} cipher={tls.get('cipher')} verify_ok={tls.get('verify_ok')}"
    if tls.get("error") and not tls.get("verify_ok"):
        sev = Severity.HIGH if "verification failed" in str(tls.get("error")) else Severity.MEDIUM
        out.append(_f("TLS certificate problem", sev, "transport", target.url,
                      description=f"Certificate did not validate: {tls.get('error')}",
                      recommendation="Install a valid, trusted certificate with a correct hostname and chain.",
                      cwe="CWE-295", owasp="A02:2021 Cryptographic Failures",
                      evidence=ev, confidence="high"))
    if tls.get("self_signed"):
        out.append(_f("Self-signed TLS certificate", Severity.MEDIUM, "transport", target.url,
                      recommendation="Use a certificate from a trusted CA.", evidence=ev, confidence="high"))
    if tls.get("expired"):
        out.append(_f("Expired TLS certificate", Severity.HIGH, "transport", target.url,
                      recommendation="Renew the certificate and automate renewal.", evidence=ev, confidence="high"))
    elif isinstance(tls.get("days_left"), int) and tls["days_left"] < 21:
        out.append(_f("TLS certificate expiring soon", Severity.LOW, "transport", target.url,
                      description=f"Certificate expires in {tls['days_left']} days.",
                      recommendation="Renew ahead of expiry; automate with ACME.", evidence=ev, confidence="high"))
    proto = str(tls.get("protocol") or "")
    if proto in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
        out.append(_f(f"Obsolete TLS protocol negotiated ({proto})", Severity.MEDIUM, "transport", target.url,
                      recommendation="Disable TLS < 1.2; prefer TLS 1.3.", cwe="CWE-326", evidence=ev, confidence="high"))
    cipher = str(tls.get("cipher") or "")
    if re.search(r"RC4|3DES|DES|NULL|EXPORT|MD5", cipher, re.I):
        out.append(_f("Weak TLS cipher negotiated", Severity.MEDIUM, "transport", target.url,
                      recommendation="Remove weak ciphers; use modern AEAD suites.", evidence=cipher, confidence="high"))
    return out


# ---------------------------------------------------------------------------
# disclosure / methods / cors
# ---------------------------------------------------------------------------
def check_info_disclosure(ctx, target: Target) -> list:
    out: list = []
    r = ctx.http.get(target.url, intensity=Intensity.SAFE)
    if not r.ok:
        return out
    for h in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator", "x-runtime"):
        v = r.header(h)
        if v and re.search(r"\d", v):
            out.append(_f(f"Version disclosure via {h} header", Severity.LOW, "disclosure", r.url or target.url,
                          description=f"Response advertises software version: {h}: {v}",
                          recommendation=f"Suppress or genericise the {h} header.",
                          cwe="CWE-200", evidence=f"{h}: {v}", confidence="high"))
    body = r.body or ""
    trace_pats = [
        (r"Traceback \(most recent call last\)", "Python traceback"),
        (r"java\.lang\.[A-Za-z.]+Exception", "Java stack trace"),
        (r"at [\w.$]+\([\w.]+\.java:\d+\)", "Java stack trace"),
        (r"Warning: .*? in .*? on line \d+", "PHP warning"),
        (r"Fatal error: .*? in .*? on line \d+", "PHP fatal error"),
        (r"ORA-\d{5}|SQL syntax.*MySQL|PostgreSQL.*ERROR|SQLite3::", "SQL error message"),
        (r"<b>Notice</b>: ", "PHP notice"),
    ]
    for pat, label in trace_pats:
        m = re.search(pat, body)
        if m:
            out.append(_f(f"Verbose error / {label} exposed", Severity.MEDIUM, "disclosure", r.url or target.url,
                          description="The application leaks internal error details to clients.",
                          recommendation="Disable debug mode in production; return generic error pages.",
                          cwe="CWE-209", owasp="A05:2021 Security Misconfiguration",
                          evidence=m.group(0)[:160], confidence="medium"))
            break
    return out


def check_http_methods(ctx, target: Target) -> list:
    out: list = []
    try:
        r = ctx.http.options(target.url, intensity=Intensity.SAFE)
    except Exception:
        return out
    if not r.ok:
        return out
    allow = r.header("allow").upper()
    if "TRACE" in allow:
        out.append(_f("HTTP TRACE method enabled", Severity.MEDIUM, "config", target.url,
                      description="TRACE is enabled (Cross-Site Tracing risk).",
                      recommendation="Disable the TRACE method.", cwe="CWE-16", evidence=f"Allow: {allow}", confidence="high"))
    dangerous = [m for m in ("PUT", "DELETE", "CONNECT", "PATCH") if m in allow]
    if dangerous:
        out.append(_f(f"Potentially dangerous HTTP methods: {', '.join(dangerous)}", Severity.LOW, "config", target.url,
                      description="The server advertises write/modify methods; confirm they are authenticated & intended.",
                      recommendation="Restrict methods to those required; enforce authz on write methods.",
                      evidence=f"Allow: {allow}", confidence="medium"))
    return out


def check_cors(ctx, target: Target) -> list:
    out: list = []
    evil = "https://wraith-cors-probe.example"
    r = ctx.http.get(target.url, intensity=Intensity.SAFE, headers={"Origin": evil})
    if not r.ok:
        return out
    acao = r.header("access-control-allow-origin")
    acac = r.header("access-control-allow-credentials").lower()
    if acao == evil:
        sev = Severity.HIGH if acac == "true" else Severity.MEDIUM
        out.append(_f("CORS reflects arbitrary Origin", sev, "cors", r.url or target.url,
                      description=f"Server reflected the attacker Origin ({evil}) in Access-Control-Allow-Origin"
                                  + (" with credentials allowed" if acac == "true" else "") + ".",
                      recommendation="Validate Origin against an allowlist; never reflect arbitrary origins with credentials.",
                      cwe="CWE-942", owasp="A05:2021 Security Misconfiguration",
                      evidence=f"ACAO: {acao}; ACAC: {acac or 'n/a'}", confidence="high"))
    elif acao == "*" and acac == "true":
        out.append(_f("CORS wildcard with credentials", Severity.HIGH, "cors", r.url or target.url,
                      recommendation="Do not combine Access-Control-Allow-Origin:* with credentials.",
                      cwe="CWE-942", evidence="ACAO: *; ACAC: true", confidence="high"))
    elif acao == "null":
        out.append(_f("CORS allows 'null' origin", Severity.MEDIUM, "cors", r.url or target.url,
                      recommendation="Reject the 'null' origin.", cwe="CWE-942", evidence="ACAO: null", confidence="high"))
    return out


# ---------------------------------------------------------------------------
# active: exposure / paths / redirects / graphql / wordpress / reflection
# ---------------------------------------------------------------------------
def _get_active(ctx, url):
    try:
        return ctx.http.get(url, intensity=Intensity.ACTIVE)
    except Exception:
        return None


def check_exposure(ctx, target: Target) -> list:
    out: list = []
    base = target.origin + "/"
    high_risk = {".env", ".git/head", ".git/config", "id_rsa", ".ssh/id_rsa", ".htpasswd",
                 "backup.sql", "db.sql", "dump.sql", "database.sql", "wp-config.php.bak"}
    for path in SENSITIVE_FILES:
        url = urljoin(base, path)
        r = _get_active(ctx, url)
        if r is None:
            break  # scope/authorization raised -> module not permitted
        if r.ok and r.status == 200 and r.raw_len > 0:
            ctype = r.header("content-type").lower()
            if "text/html" in ctype and re.search(r"<title>.*(404|not found).*</title>", r.body, re.I):
                continue
            key = path.lower()
            sev = Severity.CRITICAL if key in high_risk else Severity.MEDIUM
            if key in (".git/head", ".git/config"):
                sev = Severity.HIGH
            out.append(_f(f"Exposed sensitive resource: /{path}", sev, "exposure", url,
                          description="A resource that should not be publicly reachable returned 200.",
                          recommendation="Block access to this path at the web server / remove it from the web root.",
                          cwe="CWE-538", owasp="A05:2021 Security Misconfiguration",
                          evidence=f"HTTP 200, {r.raw_len} bytes, {ctype}", confidence="high"))
    # directory listing
    r = _get_active(ctx, target.origin + "/")
    if r and r.ok and re.search(r"<title>Index of /|Directory listing for", r.body, re.I):
        out.append(_f("Directory listing enabled", Severity.MEDIUM, "exposure", target.origin + "/",
                      recommendation="Disable automatic directory indexing.", cwe="CWE-548", confidence="high"))
    return out


def check_common_paths(ctx, target: Target) -> list:
    out: list = []
    base = target.origin + "/"
    found = []
    for path in COMMON_PATHS:
        url = urljoin(base, path)
        r = _get_active(ctx, url)
        if r is None:
            break
        if r.ok and r.status in (200, 301, 302, 401, 403):
            found.append((path, r.status))
            low = path.lower()
            if low in ("actuator/env", "actuator") and r.status == 200 and ("propertySources" in r.body or "activeProfiles" in r.body):
                out.append(_f("Spring Boot Actuator exposed", Severity.HIGH, "exposure", url,
                              description="Actuator endpoints are publicly reachable and may leak env/secrets.",
                              recommendation="Secure or disable Actuator in production; bind to management port with auth.",
                              cwe="CWE-200", evidence=f"HTTP {r.status}", confidence="high"))
            # openapi.json / swagger.json are reported in detail by the api_docs module
            if low in ("swagger-ui/", "api-docs/") and r.status == 200:
                out.append(_f(f"API documentation UI exposed: /{path}", Severity.LOW, "exposure", url,
                              description="API docs UI is publicly reachable (useful recon for an attacker).",
                              recommendation="Restrict API docs to non-production or authenticated users.",
                              evidence=f"HTTP {r.status}", confidence="high"))
    if found:
        listing = ", ".join(f"/{p} ({s})" for p, s in found[:25])
        out.append(_f("Reachable administrative / sensitive endpoints", Severity.INFO, "recon", base,
                      description="Endpoints discovered that are worth reviewing for authn/authz: " + listing,
                      recommendation="Ensure each requires appropriate authentication and authorization.",
                      evidence=listing, confidence="high"))
    return out


def check_graphql(ctx, target: Target) -> list:
    out: list = []
    for path in ("graphql", "api/graphql", "v1/graphql", "query"):
        url = target.origin + "/" + path
        q = '{"query":"query{__schema{types{name}}}"}'
        try:
            r = ctx.http.request("POST", url, intensity=Intensity.ACTIVE,
                                 headers={"Content-Type": "application/json"}, data=q.encode())
        except Exception:
            return out
        if r.ok and r.status == 200 and "__schema" in r.body and '"types"' in r.body:
            out.append(_f("GraphQL introspection enabled", Severity.MEDIUM, "api", url,
                          description="The GraphQL endpoint answers introspection queries, exposing the full schema.",
                          recommendation="Disable introspection in production or require authentication.",
                          cwe="CWE-200", evidence="__schema returned type list", confidence="high"))
            break
    return out


def check_wordpress(ctx, target: Target) -> list:
    out: list = []
    users = target.origin + "/wp-json/wp/v2/users"
    r = _get_active(ctx, users)
    if r is None:
        return out
    if r.ok and r.status == 200 and re.search(r'"slug"\s*:', r.body):
        names = re.findall(r'"slug"\s*:\s*"([^"]+)"', r.body)
        out.append(_f("WordPress user enumeration via REST API", Severity.MEDIUM, "cms", users,
                      description="The /wp-json/wp/v2/users endpoint discloses usernames: " + ", ".join(names[:10]),
                      recommendation="Restrict the users REST endpoint; mask author slugs.",
                      cwe="CWE-200", evidence=", ".join(names[:10]), confidence="high"))
    xmlrpc = target.origin + "/xmlrpc.php"
    try:
        rp = ctx.http.request("POST", xmlrpc, intensity=Intensity.ACTIVE,
                              data=b"<?xml version='1.0'?><methodCall><methodName>system.listMethods</methodName><params></params></methodCall>")
        if rp.ok and "methodResponse" in rp.body:
            out.append(_f("WordPress XML-RPC enabled", Severity.LOW, "cms", xmlrpc,
                          description="xmlrpc.php is enabled (amplification / brute-force via system.multicall).",
                          recommendation="Disable XML-RPC if unused.", confidence="high", evidence="methodResponse received"))
    except Exception:
        pass
    return out


def check_open_redirect(ctx, target: Target) -> list:
    out: list = []
    marker = "https://wraith-oob.example/redir"
    param_names = ("next", "url", "redirect", "redirect_uri", "return", "returnUrl", "dest", "destination", "continue", "r")
    urls = ctx.intel.get("crawl", {}).get("param_urls", []) or [target.url]
    tested = 0
    for u in urls:
        sp = urlsplit(u)
        qs = dict(parse_qsl(sp.query))
        candidates = [p for p in qs if p.lower() in param_names]
        if not candidates:
            continue
        for p in candidates:
            newqs = dict(qs)
            newqs[p] = marker
            test = urlunsplit((sp.scheme, sp.netloc, sp.path, urlencode(newqs), ""))
            try:
                r = ctx.http.get(test, intensity=Intensity.ACTIVE, allow_redirects=False)
            except Exception:
                return out
            loc = r.header("location")
            if loc.startswith(marker) or loc.startswith("//wraith-oob.example"):
                out.append(_f(f"Open redirect via '{p}' parameter", Severity.MEDIUM, "redirect", test,
                              description="A user-controlled parameter is used in a redirect without validation.",
                              recommendation="Validate redirect targets against an allowlist of internal paths.",
                              cwe="CWE-601", owasp="A01:2021 Broken Access Control",
                              evidence=f"Location: {loc[:120]}", confidence="high"))
            tested += 1
            if tested >= 15:
                return out
    return out


def check_reflection(ctx, target: Target) -> list:
    """Safe reflected-input signal (NOT a weaponised XSS payload). Injects a
    benign alphanumeric marker and reports if it is reflected unencoded — a lead
    to verify manually or with dalfox, not a confirmed exploit."""
    out: list = []
    urls = ctx.intel.get("crawl", {}).get("param_urls", [])
    tested = 0
    for u in urls:
        sp = urlsplit(u)
        qs = dict(parse_qsl(sp.query))
        if not qs:
            continue
        for p in list(qs):
            newqs = dict(qs)
            newqs[p] = MARKER
            test = urlunsplit((sp.scheme, sp.netloc, sp.path, urlencode(newqs), ""))
            try:
                r = ctx.http.get(test, intensity=Intensity.ACTIVE)
            except Exception:
                return out
            if r.ok and MARKER in r.body:
                ctype = r.header("content-type").lower()
                if "html" in ctype:
                    out.append(_f(f"Reflected user input in '{p}' (verify for XSS)", Severity.LOW, "injection", test,
                                  description="A parameter value is reflected into the HTML response. Confirm output "
                                              "encoding / test for reflected XSS with dalfox.",
                                  recommendation="Context-encode all user input on output; add CSP.",
                                  cwe="CWE-79", owasp="A03:2021 Injection",
                                  evidence=f"marker '{MARKER}' reflected in {ctype}", confidence="low"))
            tested += 1
            if tested >= 20:
                return out
    return out


def check_robots(ctx, target: Target) -> list:
    out: list = []
    r = ctx.http.get(target.origin + "/robots.txt", intensity=Intensity.SAFE)
    if r.ok and r.status == 200 and r.raw_len > 0 and "html" not in r.header("content-type").lower():
        disallow = re.findall(r"(?im)^\s*Disallow:\s*(\S+)", r.body)
        if disallow:
            ctx.intel.setdefault("robots_disallow", []).extend(disallow)
            out.append(_f("robots.txt discloses paths", Severity.INFO, "recon", r.url,
                          description="Disallowed paths hint at sensitive areas: " + ", ".join(disallow[:20]),
                          recommendation="Don't rely on robots.txt to hide sensitive paths; enforce authz.",
                          evidence=", ".join(disallow[:20]), confidence="high"))
    return out


# ---------------------------------------------------------------------------
# identity / tokens / templates / host-header / api — the v2 specialist checks
# ---------------------------------------------------------------------------
def _b64url_json(segment: str):
    pad = "=" * (-len(segment) % 4)
    try:
        return json.loads(base64.urlsafe_b64decode(segment + pad).decode("utf-8", "replace"))
    except Exception:
        return None


_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*")


def check_jwt(ctx, target: Target) -> list:
    """Passively analyse any JWTs already observed (cookies, headers, bodies, and
    the configured bearer/cookie auth material). No requests are forged — this is
    pure inspection of tokens the app itself emitted."""
    out: list = []
    blobs: list = []
    for r in ctx.intel.get("responses", []) or []:
        blobs.append(str(getattr(r, "headers", {})))
        blobs.append(getattr(r, "body", "") or "")
    # include auth material the operator supplied
    http = ctx.http
    blobs.append(str(getattr(http, "auth_headers", {})))
    blobs.append(getattr(http, "static_cookie", "") or "")

    seen: set = set()
    for blob in blobs:
        for tok in _JWT_RE.findall(blob or ""):
            key = tok[:32]
            if key in seen:
                continue
            seen.add(key)
            parts = tok.split(".")
            if len(parts) < 2:
                continue
            header = _b64url_json(parts[0]) or {}
            payload = _b64url_json(parts[1]) or {}
            alg = str(header.get("alg", "")).lower()
            claims = ", ".join(sorted(k for k in payload)) if isinstance(payload, dict) else ""
            if alg == "none":
                out.append(_f("JWT accepts 'none' algorithm", Severity.HIGH, "auth", target.url,
                              description="A JSON Web Token uses alg=none (unsigned). If the server accepts it, "
                                          "an attacker can forge arbitrary claims (e.g. elevate to admin).",
                              recommendation="Reject alg=none; pin expected algorithms server-side; verify signatures.",
                              cwe="CWE-347", owasp="A02:2021 Cryptographic Failures",
                              references=["https://cwe.mitre.org/data/definitions/347.html"],
                              evidence=f"alg=none header={json.dumps(header)[:80]}", confidence="high"))
                continue
            notes = []
            if alg.startswith("hs"):
                notes.append(f"symmetric signing ({alg.upper()}) — a weak/guessable secret allows forgery")
            if isinstance(payload, dict) and "exp" not in payload:
                notes.append("no 'exp' claim — token may never expire")
            if notes:
                out.append(_f("JWT weaknesses observed", Severity.LOW, "auth", target.url,
                              description="A JWT in use has: " + "; ".join(notes) + ".",
                              recommendation="Use strong asymmetric keys or a high-entropy HMAC secret and always set a short exp.",
                              cwe="CWE-1270", owasp="A07:2021 Identification and Authentication Failures",
                              evidence=f"alg={alg} claims=[{claims}]", confidence="medium"))
            else:
                out.append(_f("JSON Web Token in use", Severity.INFO, "auth", target.url,
                              description="JWT-based authentication detected (review signing, expiry and claim validation).",
                              evidence=f"alg={alg} claims=[{claims}]", confidence="high", module="jwt"))
    return out


def check_security_txt(ctx, target: Target) -> list:
    out: list = []
    found = False
    for path in (".well-known/security.txt", "security.txt"):
        r = ctx.http.get(target.origin + "/" + path, intensity=Intensity.SAFE)
        if r.ok and r.status == 200 and r.raw_len > 0 and "html" not in r.header("content-type").lower():
            found = True
            contact = re.findall(r"(?im)^\s*Contact:\s*(\S+)", r.body)
            out.append(_f("security.txt published", Severity.INFO, "recon", r.url,
                          description="A security.txt disclosure policy is published.",
                          evidence=(", ".join(contact[:3]) or "present"), confidence="high"))
            break
    if not found:
        out.append(_f("No security.txt disclosure policy", Severity.INFO, "config", target.origin + "/.well-known/security.txt",
                      description="No /.well-known/security.txt was found; researchers have no documented way to report issues.",
                      recommendation="Publish /.well-known/security.txt with a Contact and Policy (RFC 9116).",
                      references=["https://www.rfc-editor.org/rfc/rfc9116"], confidence="high"))
    return out


def check_ssti(ctx, target: Target) -> list:
    """Benign server-side template injection probe (1337*7). Does NOT run code —
    it only checks whether a template engine evaluates an arithmetic expression."""
    out: list = []
    urls = ctx.intel.get("crawl", {}).get("param_urls", [])
    tested = 0
    for u in urls:
        sp = urlsplit(u)
        qs = dict(parse_qsl(sp.query))
        if not qs:
            continue
        for p in list(qs):
            newqs = dict(qs)
            newqs[p] = SSTI_PAYLOAD
            test = urlunsplit((sp.scheme, sp.netloc, sp.path, urlencode(newqs), ""))
            try:
                r = ctx.http.get(test, intensity=Intensity.ACTIVE)
            except Exception:
                return out
            # 9359 == 1337*7 is distinctive; the payload never contains it, so its
            # appearance means a template engine evaluated the expression.
            if r.ok and SSTI_EXPECT in (r.body or ""):
                out.append(_f(f"Server-side template injection via '{p}'", Severity.HIGH, "injection", test,
                              description="A template engine evaluated an injected expression (1337*7 rendered as 9359). "
                                          "SSTI commonly leads to remote code execution.",
                              recommendation="Never pass user input into template source; use context-safe rendering / sandboxing.",
                              cwe="CWE-1336", owasp="A03:2021 Injection",
                              references=["https://portswigger.net/web-security/server-side-template-injection"],
                              evidence=f"payload evaluated: {SSTI_EXPECT} present, literal '1337*7' absent", confidence="high"))
                return out
            tested += 1
            if tested >= 15:
                return out
    return out


def check_host_header(ctx, target: Target) -> list:
    """Detect Host / X-Forwarded-Host reflection (password-reset poisoning,
    cache poisoning, routing-based SSRF leads)."""
    out: list = []
    probe = "wraith-hostprobe.example"
    attempts = [
        ({"Host": probe}, "Host"),
        ({"X-Forwarded-Host": probe}, "X-Forwarded-Host"),
    ]
    for hdrs, label in attempts:
        try:
            r = ctx.http.get(target.url, intensity=Intensity.ACTIVE, headers=hdrs, allow_redirects=False)
        except Exception:
            return out
        loc = r.header("location")
        if probe in loc:
            out.append(_f(f"Host header reflected in redirect ({label})", Severity.MEDIUM, "config", target.url,
                          description=f"A spoofed {label} is reflected into the Location header, enabling redirect/"
                                      "password-reset poisoning.",
                          recommendation="Build absolute URLs from a trusted, server-configured hostname — never from the request Host.",
                          cwe="CWE-644", owasp="A05:2021 Security Misconfiguration",
                          evidence=f"{label}: {probe} -> Location: {loc[:120]}", confidence="high"))
            return out
        if r.ok and probe in (r.body or ""):
            out.append(_f(f"Host header reflected in response body ({label})", Severity.LOW, "config", target.url,
                          description=f"A spoofed {label} is reflected into the page (e.g. an absolute link), a lead for "
                                      "cache poisoning or link hijacking.",
                          recommendation="Derive hostnames from server config, not the Host header; set an allowlist of expected hosts.",
                          cwe="CWE-644", owasp="A05:2021 Security Misconfiguration",
                          evidence=f"{label}: {probe} reflected in body", confidence="medium"))
            return out
    return out


def check_api_docs(ctx, target: Target) -> list:
    out: list = []
    candidates = ("openapi.json", "swagger.json", "v3/api-docs", "api-docs",
                  "swagger/v1/swagger.json", "openapi.yaml", ".well-known/openapi")
    for path in candidates:
        url = target.origin + "/" + path
        r = _get_active(ctx, url)
        if r is None:
            break
        if not (r.ok and r.status == 200 and r.raw_len > 0):
            continue
        body = r.body or ""
        if not re.search(r'"(openapi|swagger)"\s*:', body) and '"paths"' not in body:
            continue
        paths_n, ops = 0, []
        try:
            spec = json.loads(body)
            paths = spec.get("paths", {}) if isinstance(spec, dict) else {}
            paths_n = len(paths)
            ops = list(paths)[:8]
        except Exception:
            paths_n = body.count('"/')
        out.append(_f(f"OpenAPI/Swagger specification exposed: /{path}", Severity.MEDIUM, "api", url,
                      description=f"A machine-readable API spec is publicly reachable ({paths_n} paths), handing an "
                                  "attacker the full endpoint/parameter map.",
                      recommendation="Restrict API specs/docs to authenticated or non-production environments.",
                      cwe="CWE-200", owasp="A05:2021 Security Misconfiguration",
                      evidence=f"HTTP 200, {paths_n} paths" + (f"; e.g. {', '.join(ops)}" if ops else ""),
                      confidence="high"))
        return out
    return out


_TAKEOVER_SIGS = [
    ("NoSuchBucket", "AWS S3"),
    ("The specified bucket does not exist", "AWS S3"),
    ("There isn't a GitHub Pages site here", "GitHub Pages"),
    ("herokucdn.com/error-pages/no-such-app.html", "Heroku"),
    ("The request could not be satisfied", "CloudFront (misconfig)"),
    ("Fastly error: unknown domain", "Fastly"),
    ("Sorry, this shop is currently unavailable", "Shopify"),
    ("Do you want to register", "Unbounce/Tilda"),
    ("project not found", "Surge.sh"),
    ("Repository not found", "GitHub"),
]


def check_subdomain_takeover(ctx, target: Target) -> list:
    """For in-scope discovered subdomains, flag dangling-service fingerprints that
    indicate a possible takeover. Out-of-scope subdomains are skipped by the gate."""
    out: list = []
    subs = ctx.intel.get("subdomains", []) or []
    if not subs:
        return out
    tested = 0
    for sub in subs[:25]:
        t = Target.parse(sub if "://" in sub else "https://" + sub)
        if not ctx.scope.in_scope(t):
            continue
        r = _get_active(ctx, t.url)
        if r is None:
            break
        if not r.ok:
            continue
        body = r.body or ""
        for sig, service in _TAKEOVER_SIGS:
            if sig.lower() in body.lower():
                out.append(_f(f"Possible subdomain takeover: {t.host}", Severity.HIGH, "exposure", t.url,
                              description=f"{t.host} appears to point at an unclaimed {service} resource "
                                          "(dangling DNS), which an attacker could claim to serve content on your domain.",
                              recommendation="Remove the dangling DNS record or re-claim the backing resource.",
                              cwe="CWE-350", owasp="A05:2021 Security Misconfiguration",
                              evidence=f"signature: {sig!r} ({service})", confidence="medium"))
                break
        tested += 1
        if tested >= 25:
            break
    return out


# ---------------------------------------------------------------------------
# registry
# ---------------------------------------------------------------------------
MODULES = {
    "security_headers":   {"fn": check_security_headers, "name": "Security headers", "min": Intensity.SAFE, "category": "headers"},
    "cookies":            {"fn": check_cookies, "name": "Cookie attributes", "min": Intensity.SAFE, "category": "session"},
    "tls":                {"fn": check_tls, "name": "TLS configuration", "min": Intensity.SAFE, "category": "transport"},
    "info_disclosure":    {"fn": check_info_disclosure, "name": "Information disclosure", "min": Intensity.SAFE, "category": "disclosure"},
    "http_methods":       {"fn": check_http_methods, "name": "HTTP methods", "min": Intensity.SAFE, "category": "config"},
    "cors":               {"fn": check_cors, "name": "CORS policy", "min": Intensity.SAFE, "category": "cors"},
    "robots":             {"fn": check_robots, "name": "robots.txt", "min": Intensity.SAFE, "category": "recon"},
    "security_txt":       {"fn": check_security_txt, "name": "security.txt policy", "min": Intensity.SAFE, "category": "config"},
    "jwt":                {"fn": check_jwt, "name": "JWT analysis", "min": Intensity.SAFE, "category": "auth"},
    "exposure":           {"fn": check_exposure, "name": "Exposed files", "min": Intensity.ACTIVE, "category": "exposure"},
    "common_paths":       {"fn": check_common_paths, "name": "Endpoint discovery", "min": Intensity.ACTIVE, "category": "recon"},
    "api_docs":           {"fn": check_api_docs, "name": "API spec exposure", "min": Intensity.ACTIVE, "category": "api"},
    "graphql":            {"fn": check_graphql, "name": "GraphQL introspection", "min": Intensity.ACTIVE, "category": "api"},
    "wordpress":          {"fn": check_wordpress, "name": "WordPress checks", "min": Intensity.ACTIVE, "category": "cms"},
    "open_redirect":      {"fn": check_open_redirect, "name": "Open redirect", "min": Intensity.ACTIVE, "category": "redirect"},
    "reflection":         {"fn": check_reflection, "name": "Reflected input", "min": Intensity.ACTIVE, "category": "injection"},
    "ssti":               {"fn": check_ssti, "name": "Template injection (SSTI)", "min": Intensity.ACTIVE, "category": "injection"},
    "host_header":        {"fn": check_host_header, "name": "Host header injection", "min": Intensity.ACTIVE, "category": "config"},
    "subdomain_takeover": {"fn": check_subdomain_takeover, "name": "Subdomain takeover", "min": Intensity.SAFE, "category": "exposure"},
}
