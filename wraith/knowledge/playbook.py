"""The Architect's planning brain.

``build_plan(engagement)`` reads what the Analyst fingerprinted, checks which
external tools are installed, respects the (already scope-capped) intensity, and
returns an ordered list of AttackerSpecs. This is where WRAITH "self-builds":
no attacker is hard-wired — the roster is synthesised from evidence each run.
"""
from __future__ import annotations

from ..core.models import AttackerSpec, Intensity
from ..tools import registry
from . import fingerprints as fp


def build_plan(engagement) -> list:
    intensity: Intensity = engagement.intensity
    sigs = engagement.fingerprints
    names = {n.lower() for n in fp.names(sigs)}
    cats = fp.categories(sigs)
    inv = registry.inventory()

    def have(tool):
        return inv.get(tool, {}).get("available", False)

    def tools_in(category):
        return [n for n, m in inv.items() if m["category"] == category and m["available"]]

    specs: list = []

    def add(key, name, specialization, modules=None, tools=None, priority=50,
            rationale="", min_intensity=Intensity.SAFE):
        if intensity < min_intensity:
            return
        tools = [t for t in (tools or []) if have(t)]
        modules = modules or []
        if not modules and not tools:
            return
        specs.append(AttackerSpec(key=key, name=name, specialization=specialization,
                                  modules=modules, tools=tools, priority=priority,
                                  rationale=rationale, min_intensity=min_intensity))

    # ---- always-on baseline (SAFE) ----
    add("transport", "Transport Security Operator", "TLS / HTTPS",
        modules=["tls"], tools=tools_in("tls"), priority=90,
        rationale="Every target is assessed for transport security.")
    add("headers", "Header & Method Operator", "HTTP hardening",
        modules=["security_headers", "http_methods"], priority=85,
        rationale="Baseline security-header and HTTP-method review.")
    add("session", "Session Operator", "Cookies / sessions",
        modules=["cookies"], priority=70,
        rationale="Cookie and session attribute review.")
    add("cors", "CORS Operator", "Cross-origin policy",
        modules=["cors"], priority=65,
        rationale="Cross-origin resource sharing policy review.")
    add("disclosure", "Disclosure Operator", "Information leakage",
        modules=["info_disclosure", "robots", "security_txt"], priority=60,
        rationale="Version banners, verbose errors and metadata files.")
    add("identity", "Identity & Token Operator", "Auth tokens / JWT",
        modules=["jwt"], priority=63,
        rationale="Analyse any JWTs or auth tokens the app emits (alg, expiry, claims).")

    # ---- template scanner (ACTIVE) ----
    add("nuclei", "Nuclei Scanner Operator", "Template-based scanning",
        tools=["nuclei"], priority=80, min_intensity=Intensity.ACTIVE,
        rationale="Nuclei is installed; run community vulnerability templates.")

    # ---- port/service recon (ACTIVE) ----
    add("ports", "Network Recon Operator", "Ports & services",
        tools=["nmap"], priority=55, min_intensity=Intensity.ACTIVE,
        rationale="nmap is installed; enumerate exposed services.")

    # ---- exposure + endpoint discovery (ACTIVE) ----
    add("exposure", "Exposure Operator", "Sensitive files & endpoints",
        modules=["exposure", "common_paths"], tools=tools_in("fuzz"),
        priority=75, min_intensity=Intensity.ACTIVE,
        rationale="Probe for exposed files and discoverable admin/API endpoints.")

    # ---- open redirect + reflection + SSTI + host-header (ACTIVE) ----
    add("inputs", "Input Handling Operator", "Redirects / reflection / SSTI",
        modules=["open_redirect", "reflection", "ssti", "host_header"],
        priority=58, min_intensity=Intensity.ACTIVE,
        rationale="Parameters were observed during crawl; test reflection, SSTI, redirects & Host-header handling.")

    # ---- conditional specialists, derived from fingerprints ----
    if "wordpress" in names:
        add("cms.wordpress", "WordPress Specialist", "WordPress",
            modules=["wordpress"], tools=["wpscan"], priority=78, min_intensity=Intensity.ACTIVE,
            rationale="WordPress fingerprinted — enumerate users, XML-RPC, plugin CVEs.")

    if "api" in cats or "graphql" in names or intensity >= Intensity.ACTIVE:
        add("api.graphql", "API Specialist", "GraphQL / REST / OpenAPI",
            modules=["graphql", "api_docs"], priority=62, min_intensity=Intensity.ACTIVE,
            rationale="Probe for GraphQL introspection and exposed OpenAPI/Swagger specs.")

    # ---- attack-surface specialist when subdomains were discovered ----
    if engagement.intel.get("subdomains"):
        add("surface.takeover", "Attack Surface Operator", "Subdomain takeover",
            modules=["subdomain_takeover"], priority=64,
            rationale="Subdomains were discovered — check in-scope ones for dangling-service takeover.")

    php_like = {"php", "wordpress", "laravel", "drupal", "joomla"} & names
    has_params = bool((engagement.intel.get("crawl") or {}).get("param_urls"))
    if (php_like or "language" in cats or has_params) and have("sqlmap"):
        add("injection.sqli", "SQL Injection Specialist", "SQLi",
            tools=["sqlmap"], priority=72, min_intensity=Intensity.AGGRESSIVE,
            rationale="Request parameters discovered (crawl/katana/arjun) + sqlmap installed — test them for SQLi.")

    spa = {"react", "vue.js", "angular", "next.js", "nuxt.js"} & names
    if (spa or "injection" in cats or True) and have("dalfox"):
        add("injection.xss", "XSS Specialist", "Cross-site scripting",
            modules=["reflection"], tools=["dalfox"], priority=68, min_intensity=Intensity.AGGRESSIVE,
            rationale="dalfox installed — fuzz reflected parameters for XSS.")

    specs.sort(key=lambda s: s.priority, reverse=True)
    return specs
