"""Discovery + guarded execution of external OSS security tools.

WRAITH works with zero external tools (see native.py). When these binaries are
present on PATH, the relevant attacker agents light up and use them. Every
invocation that targets a host passes ``ScopeGuard.check`` first, exactly like
native requests, and is recorded in the audit log. Commands are built as arg
lists (never ``shell=True``).
"""
from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Optional

from ..core.models import Intensity, Target

# name -> metadata. category drives which attacker can use it.
CATALOG: dict = {
    # --- recon / discovery ---
    "nmap":        {"category": "recon", "desc": "Port & service scanner", "url": "https://nmap.org"},
    "httpx":       {"category": "recon", "desc": "Fast HTTP prober/fingerprinter", "url": "https://github.com/projectdiscovery/httpx"},
    "subfinder":   {"category": "recon", "desc": "Passive subdomain enumeration", "url": "https://github.com/projectdiscovery/subfinder"},
    "amass":       {"category": "recon", "desc": "Attack-surface mapping", "url": "https://github.com/owasp-amass/amass"},
    "dnsx":        {"category": "recon", "desc": "DNS toolkit", "url": "https://github.com/projectdiscovery/dnsx"},
    "whatweb":     {"category": "recon", "desc": "Web technology fingerprinter", "url": "https://github.com/urbanadventurer/WhatWeb"},
    "katana":      {"category": "recon", "desc": "Next-gen crawler", "url": "https://github.com/projectdiscovery/katana"},
    "gau":         {"category": "recon", "desc": "Fetch known URLs (wayback/otx)", "url": "https://github.com/lc/gau"},
    "waybackurls": {"category": "recon", "desc": "Fetch URLs from the Wayback Machine", "url": "https://github.com/tomnomnom/waybackurls"},
    # --- vulnerability scanning ---
    "nuclei":      {"category": "vuln", "desc": "Template-based vulnerability scanner", "url": "https://github.com/projectdiscovery/nuclei"},
    "nikto":       {"category": "vuln", "desc": "Web server misconfig scanner", "url": "https://github.com/sullo/nikto"},
    "wpscan":      {"category": "cms", "desc": "WordPress security scanner", "url": "https://wpscan.com"},
    "testssl.sh":  {"category": "tls", "desc": "TLS/SSL configuration tester", "url": "https://testssl.sh"},
    "sslyze":      {"category": "tls", "desc": "TLS configuration analyzer", "url": "https://github.com/nabla-c0d3/sslyze"},
    # --- active web testing ---
    "ffuf":        {"category": "fuzz", "desc": "Content/parameter fuzzer", "url": "https://github.com/ffuf/ffuf"},
    "gobuster":    {"category": "fuzz", "desc": "Directory/DNS/vhost brute-forcer", "url": "https://github.com/OJ/gobuster"},
    "sqlmap":      {"category": "injection", "desc": "Automated SQL injection", "url": "https://sqlmap.org"},
    "dalfox":      {"category": "injection", "desc": "XSS scanner/parameter analyzer", "url": "https://github.com/hahwul/dalfox"},
    "arjun":       {"category": "discovery", "desc": "HTTP parameter discovery", "url": "https://github.com/s0md3v/Arjun"},
}


@dataclass
class ToolResult:
    name: str
    available: bool
    rc: Optional[int] = None
    stdout: str = ""
    stderr: str = ""
    cmd: list = field(default_factory=list)
    error: Optional[str] = None
    timed_out: bool = False

    @property
    def ok(self) -> bool:
        return self.available and not self.error and not self.timed_out


def inventory() -> dict:
    """Map of tool name -> {available, path, category, desc, url}."""
    out: dict = {}
    for name, meta in CATALOG.items():
        path = shutil.which(name)
        out[name] = {"available": path is not None, "path": path, **meta}
    return out


def available_in(category: str) -> list:
    inv = inventory()
    return [n for n, m in inv.items() if m["category"] == category and m["available"]]


class ToolRunner:
    def __init__(self, scope, audit, bus, config) -> None:
        self.scope = scope
        self.audit = audit
        self.bus = bus
        self.config = config
        self._inv = inventory()

    def is_available(self, name: str) -> bool:
        return self._inv.get(name, {}).get("available", False)

    def path(self, name: str) -> Optional[str]:
        return self._inv.get(name, {}).get("path")

    def run(self, name: str, args: list, target: Optional[Target] = None,
            intensity: Intensity = Intensity.ACTIVE, timeout: int = 180) -> ToolResult:
        if not self.config.enable_external_tools:
            return ToolResult(name, available=False, error="external tools disabled in config")
        path = self.path(name)
        if not path:
            return ToolResult(name, available=False, error="binary not found on PATH")
        # scope gate — a tool may not touch an out-of-scope / unauthorized target
        if target is not None:
            self.scope.check(target, intensity)
        cmd = [path] + [str(a) for a in args]
        self.audit.record("tool.exec", tool=name, cmd=cmd,
                          target=target.host if target else None, intensity=intensity.name)
        self.bus.log(name, "exec: " + " ".join(cmd), level="tool")
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True,
                                  timeout=timeout, check=False)
            return ToolResult(name, available=True, rc=proc.returncode,
                             stdout=proc.stdout, stderr=proc.stderr, cmd=cmd)
        except subprocess.TimeoutExpired:
            return ToolResult(name, available=True, cmd=cmd, timed_out=True,
                             error=f"timed out after {timeout}s")
        except Exception as exc:
            return ToolResult(name, available=True, cmd=cmd, error=str(exc))
