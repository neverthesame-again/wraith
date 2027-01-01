"""Signature-based technology fingerprinting (a compact Wappalyzer-lite).

Feeds the Architect: the attacker roster is derived from what we detect here.
"""
from __future__ import annotations

import re
from typing import Iterable

from ..core.models import TechSignature

# (header_name, pattern, tech_name, category, version_group_index_or_None)
HEADER_SIGS = [
    ("server", r"nginx(?:/([\d.]+))?", "nginx", "web-server", 1),
    ("server", r"apache(?:/([\d.]+))?", "Apache httpd", "web-server", 1),
    ("server", r"microsoft-iis(?:/([\d.]+))?", "Microsoft IIS", "web-server", 1),
    ("server", r"litespeed", "LiteSpeed", "web-server", None),
    ("server", r"openresty(?:/([\d.]+))?", "OpenResty", "web-server", 1),
    ("server", r"gunicorn(?:/([\d.]+))?", "Gunicorn", "app-server", 1),
    ("server", r"werkzeug(?:/([\d.]+))?", "Werkzeug (Flask)", "framework", 1),
    ("server", r"cloudflare", "Cloudflare", "cdn", None),
    ("server", r"awselb", "AWS ELB", "infrastructure", None),
    ("server", r"tomcat", "Apache Tomcat", "app-server", None),
    ("server", r"jetty(?:/([\d.]+))?", "Jetty", "app-server", 1),
    ("x-powered-by", r"php(?:/([\d.]+))?", "PHP", "language", 1),
    ("x-powered-by", r"asp\.net", "ASP.NET", "framework", None),
    ("x-powered-by", r"express", "Express", "framework", None),
    ("x-powered-by", r"next\.js", "Next.js", "framework", None),
    ("x-powered-by", r"servlet", "Java Servlet", "framework", None),
    ("x-aspnet-version", r"([\d.]+)", "ASP.NET", "framework", 1),
    ("x-generator", r"drupal(?:\s*([\d.]+))?", "Drupal", "cms", 1),
    ("x-drupal-cache", r".*", "Drupal", "cms", None),
    ("x-shopify-stage", r".*", "Shopify", "ecommerce", None),
    ("x-varnish", r".*", "Varnish", "cache", None),
    ("x-amz-cf-id", r".*", "AWS CloudFront", "cdn", None),
    ("via", r"cloudfront", "AWS CloudFront", "cdn", None),
    ("x-akamai-transformed", r".*", "Akamai", "cdn", None),
    ("x-fastly", r".*", "Fastly", "cdn", None),
]

# (pattern, tech_name, category, version_group_or_None)
BODY_SIGS = [
    (r'wp-content|wp-includes|<meta name="generator" content="WordPress ?([\d.]+)?', "WordPress", "cms", 1),
    (r'<meta name="generator" content="Drupal ?([\d.]+)?', "Drupal", "cms", 1),
    (r'<meta name="generator" content="Joomla', "Joomla", "cms", None),
    (r'/sites/default/files', "Drupal", "cms", None),
    (r'Shopify\.theme|cdn\.shopify\.com', "Shopify", "ecommerce", None),
    (r'woocommerce', "WooCommerce", "ecommerce", None),
    (r'static\.wixstatic\.com|X-Wix-', "Wix", "cms", None),
    (r'squarespace', "Squarespace", "cms", None),
    (r'/_next/static', "Next.js", "framework", None),
    (r'window\.__NUXT__', "Nuxt.js", "framework", None),
    (r'ng-version="([\d.]+)"', "Angular", "framework", 1),
    (r'data-reactroot|react(?:-dom)?(?:\.production)?\.min\.js', "React", "framework", None),
    (r'id="__NEXT_DATA__"', "Next.js", "framework", None),
    (r'Vue\.js|vue(?:\.runtime)?(?:\.min)?\.js|data-v-[0-9a-f]{8}', "Vue.js", "framework", None),
    (r'jquery[.-]?([\d.]+)?(?:\.min)?\.js', "jQuery", "javascript", 1),
    (r'bootstrap[.-]?([\d.]+)?(?:\.min)?\.(?:js|css)', "Bootstrap", "ui", 1),
    (r'csrf-token|csrfmiddlewaretoken', "CSRF token present", "security", None),
    (r'laravel', "Laravel", "framework", None),
    (r'Rails|csrf-param', "Ruby on Rails", "framework", None),
    (r'__cfduid|cf-browser-verification', "Cloudflare", "cdn", None),
    (r'<!--\s*Google Tag Manager', "Google Tag Manager", "analytics", None),
]

# (cookie_name_pattern, tech_name, category)
COOKIE_SIGS = [
    (r"PHPSESSID", "PHP", "language"),
    (r"JSESSIONID", "Java", "language"),
    (r"ASP\.NET_SessionId|ASPSESSIONID", "ASP.NET", "framework"),
    (r"laravel_session|XSRF-TOKEN", "Laravel", "framework"),
    (r"connect\.sid", "Express", "framework"),
    (r"wordpress_|wp-settings", "WordPress", "cms"),
    (r"csrftoken|sessionid", "Django", "framework"),
    (r"_rails|_session_id", "Ruby on Rails", "framework"),
    (r"__cf_bm|__cfduid", "Cloudflare", "cdn"),
]


def _iter_headers(headers: dict):
    for k, v in (headers or {}).items():
        yield k.lower(), str(v)


def fingerprint(responses: Iterable) -> list:
    """responses: iterable of HttpResponse. Returns de-duplicated signatures."""
    found: dict = {}

    def add(name, category, version=None, confidence="medium", evidence=""):
        key = f"{category}:{name}".lower()
        if key not in found or (version and not found[key].version):
            found[key] = TechSignature(name=name, category=category, version=version,
                                       confidence=confidence, evidence=evidence[:200])

    for resp in responses:
        if resp is None:
            continue
        headers = getattr(resp, "headers", {}) or {}
        body = getattr(resp, "body", "") or ""

        for hname, pat, tech, cat, grp in HEADER_SIGS:
            val = next((v for k, v in _iter_headers(headers) if k == hname), None)
            if val is None:
                continue
            m = re.search(pat, val, re.I)
            if m:
                ver = m.group(grp) if grp and m.lastindex and grp <= (m.lastindex or 0) else None
                add(tech, cat, ver, confidence="high", evidence=f"{hname}: {val}")

        set_cookie = next((v for k, v in _iter_headers(headers) if k == "set-cookie"), "")
        for pat, tech, cat in COOKIE_SIGS:
            if re.search(pat, set_cookie, re.I):
                add(tech, cat, confidence="high", evidence=f"cookie matches /{pat}/")

        if body:
            sample = body[:400_000]
            for pat, tech, cat, grp in BODY_SIGS:
                m = re.search(pat, sample, re.I)
                if m:
                    ver = m.group(grp) if grp and (m.lastindex or 0) >= grp else None
                    add(tech, cat, ver, confidence="medium", evidence=m.group(0)[:120])

    return list(found.values())


def categories(signatures: Iterable) -> set:
    return {s.category for s in signatures}


def names(signatures: Iterable) -> set:
    return {s.name for s in signatures}
