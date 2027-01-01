"""Authenticated scanning.

Before the Analyst crawls, the Authenticator establishes a session on the
primary target so every subsequent request (crawl, native checks, external
tools that inherit cookies) runs *authenticated*. Supported modes:

    none    – unauthenticated (default)
    basic   – HTTP Basic (username/password)
    bearer  – Authorization: Bearer <token>
    header  – an arbitrary header, e.g. X-API-Key: <value>
    cookie  – a raw Cookie string captured from a logged-in browser session
    form    – a real form login: GET the login page (collecting CSRF/hidden
              fields + cookies), POST the credentials, then verify

Credentials are applied to the shared HttpClient and are **never** written to
the audit log (which records request metadata only, not bodies) nor echoed back
in findings. All requests still pass the scope gate — authentication does not
widen scope.
"""
from __future__ import annotations

import re

from .models import Finding, Intensity, Severity

_HIDDEN_HINT = re.compile(r"csrf|token|authenticity|nonce|__requestverification", re.I)


class Authenticator:
    def __init__(self, ctx) -> None:
        self.ctx = ctx
        self.cfg = dict(getattr(ctx.config, "auth", None) or {})
        self.http = ctx.http
        self.bus = ctx.bus

    # -----------------------------------------------------------------------
    def establish(self) -> dict:
        mode = str(self.cfg.get("mode", "none")).lower().strip()
        status = {"mode": mode, "authenticated": False, "detail": ""}
        if mode in ("", "none"):
            self.ctx.intel["auth"] = status
            return status

        self.ctx.set_phase("authenticate", f"Establishing a {mode} session")
        try:
            if mode == "bearer":
                token = self.cfg.get("token") or ""
                if not token:
                    raise ValueError("bearer mode needs auth.token")
                self.http.apply_bearer(token)
                status.update(authenticated=True, detail="bearer token applied to all requests")
            elif mode == "basic":
                self.http.apply_basic(self.cfg.get("username", ""), self.cfg.get("password", ""))
                status.update(authenticated=True, detail="HTTP Basic credentials applied")
            elif mode == "header":
                name = self.cfg.get("header") or "Authorization"
                self.http.apply_header(name, self.cfg.get("value", ""))
                status.update(authenticated=True, detail=f"custom header '{name}' applied")
            elif mode == "cookie":
                raw = self.cfg.get("cookie") or ""
                if not raw:
                    raise ValueError("cookie mode needs auth.cookie")
                self.http.apply_cookie(raw)
                status.update(authenticated=True, detail="session cookie applied")
            elif mode == "form":
                status.update(self._form_login())
            else:
                status["detail"] = f"unknown auth mode '{mode}'"
        except Exception as exc:  # defensive — never abort the engagement on auth
            status["detail"] = f"{type(exc).__name__}: {exc}"

        verified = self._verify()
        if verified is not None:
            status["verified"] = verified
            if not verified:
                status["authenticated"] = self.http.authenticated = False
                status["detail"] += " · session verification FAILED"

        self.ctx.intel["auth"] = status
        self.ctx.audit.record("auth", mode=mode, authenticated=status["authenticated"],
                              detail=status["detail"])
        self.bus.log("authn", f"{mode}: {status['detail']}",
                     level="info" if status["authenticated"] else "warn")
        if status["authenticated"]:
            self.ctx.add_finding(Finding(
                title="Authenticated scan session established", severity=Severity.INFO,
                category="recon", target=self.ctx.primary.url,
                description=f"WRAITH authenticated to the target via '{mode}'. Crawling and all "
                            f"checks run inside this session, reaching logged-in surface.",
                evidence=status.get("detail", "")[:160], module="authn",
                agent="Authenticator", confidence="high"))
        return status

    # -----------------------------------------------------------------------
    def _form_login(self) -> dict:
        url = self.cfg.get("login_url")
        if not url:
            raise ValueError("form mode needs auth.login_url")
        if self.http.session is None:
            return {"authenticated": False,
                    "detail": "form login needs the 'requests' package (pip install requests)"}
        user_field = self.cfg.get("user_field", "username")
        pass_field = self.cfg.get("pass_field", "password")

        data: dict = {}
        g = self.http.get(url, intensity=Intensity.SAFE)
        if g.ok and g.body:
            data.update(self._hidden_fields(g.body))
        data[user_field] = self.cfg.get("username", "")
        data[pass_field] = self.cfg.get("password", "")
        data.update(self.cfg.get("extra_fields") or {})

        r = self.http.post(url, intensity=Intensity.SAFE, data=data, allow_redirects=True)
        ok = bool(r.ok)
        success = self.cfg.get("success")
        if success:
            ok = ok and (success in (r.body or "") or success in str(r.headers))
        else:
            got_cookie = (any(k.lower() == "set-cookie" for k in (r.headers or {}))
                          or bool(getattr(self.http.session, "cookies", None)))
            # a login that bounces straight back to a password field usually failed
            looks_like_login = bool(re.search(r'type=["\']password["\']', r.body or "", re.I))
            ok = ok and got_cookie and not looks_like_login
        self.http.authenticated = ok
        detail = ("form login succeeded" if ok
                  else f"form login not confirmed (HTTP {r.status}); pass auth.success to assert")
        return {"authenticated": ok, "detail": detail}

    @staticmethod
    def _hidden_fields(body: str) -> dict:
        out: dict = {}
        for m in re.finditer(r"<input\b[^>]*>", body, re.I):
            tag = m.group(0)
            n = re.search(r'name=["\']([^"\']+)["\']', tag, re.I)
            if not n:
                continue
            t = re.search(r'type=["\']([^"\']+)["\']', tag, re.I)
            typ = (t.group(1).lower() if t else "text")
            if typ == "hidden" or _HIDDEN_HINT.search(n.group(1)):
                v = re.search(r'value=["\']([^"\']*)["\']', tag, re.I)
                out[n.group(1)] = v.group(1) if v else ""
        return out

    # -----------------------------------------------------------------------
    def _verify(self):
        vurl = self.cfg.get("verify_url")
        if not vurl:
            return None
        r = self.http.get(vurl, intensity=Intensity.SAFE)
        ok = bool(r.ok and r.status < 400)
        ind = self.cfg.get("verify_indicator")
        if ind:
            ok = ok and ind in (r.body or "")
        self.bus.log("authn", f"verify {vurl} -> {'OK' if ok else 'FAILED'} (HTTP {r.status})",
                     level="info" if ok else "warn")
        return ok
