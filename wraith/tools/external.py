"""Adapters that drive installed OSS tools and parse their output into Findings.

Every adapter is defensive: if parsing fails it still surfaces a truncated raw
summary so nothing an installed tool found is lost. All execution goes through
``ToolRunner`` (scope-gated + audited).
"""
from __future__ import annotations

import json
import os
import re
import xml.etree.ElementTree as ET

from ..core.models import Finding, Intensity, Severity, Target
from ..knowledge.wordlists import COMMON_PATHS, SENSITIVE_FILES


def _raw_finding(tool, target, res, severity=Severity.INFO):
    tail = (res.stdout or res.stderr or "").strip()
    if not tail:
        return []
    return [Finding(title=f"[{tool}] raw output captured", severity=severity, category=tool,
                    target=target, description=f"{tool} ran but structured parsing was unavailable; "
                    "review the raw output.", evidence=tail[-1200:], confidence="medium")]


# ---------------------------------------------------------------------------
def run_nuclei(runner, target: Target, **_) -> list:
    res = runner.run("nuclei", ["-u", target.url, "-jsonl", "-silent", "-duc",
                                 "-severity", "low,medium,high,critical", "-timeout", "10"],
                     target=target, intensity=Intensity.ACTIVE, timeout=900)
    if not res.ok:
        return []
    out = []
    for line in res.stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        info = obj.get("info", {}) or {}
        name = info.get("name") or obj.get("template-id") or "nuclei finding"
        matched = obj.get("matched-at") or obj.get("host") or target.url
        refs = info.get("reference") or []
        if isinstance(refs, str):
            refs = [refs]
        out.append(Finding(title=f"[nuclei] {name}", severity=Severity.parse(info.get("severity", "info")),
                           category="nuclei", target=matched, description=info.get("description", "") or "",
                           evidence=f"template={obj.get('template-id')} matched={matched}",
                           references=[r for r in refs if isinstance(r, str)][:6], confidence="high"))
    return out


def run_nmap(runner, target: Target, **_) -> list:
    res = runner.run("nmap", ["-Pn", "-T4", "--top-ports", "200", "-sV", "--version-light",
                              "-oX", "-", target.host],
                     target=target, intensity=Intensity.ACTIVE, timeout=900)
    if not res.ok or not res.stdout.strip():
        return []
    out = []
    try:
        root = ET.fromstring(res.stdout)
    except Exception:
        return _raw_finding("nmap", target.url, res)
    risky = {"21": ("FTP", Severity.MEDIUM), "23": ("Telnet", Severity.HIGH),
             "3389": ("RDP", Severity.MEDIUM), "3306": ("MySQL", Severity.MEDIUM),
             "5432": ("PostgreSQL", Severity.MEDIUM), "6379": ("Redis", Severity.HIGH),
             "27017": ("MongoDB", Severity.HIGH), "9200": ("Elasticsearch", Severity.HIGH),
             "445": ("SMB", Severity.MEDIUM), "5900": ("VNC", Severity.MEDIUM)}
    open_ports = []
    for port in root.iter("port"):
        state = port.find("state")
        if state is None or state.get("state") != "open":
            continue
        pid = port.get("portid")
        svc = port.find("service")
        sname = svc.get("name", "") if svc is not None else ""
        product = (svc.get("product", "") + " " + svc.get("version", "")).strip() if svc is not None else ""
        open_ports.append(f"{pid}/{sname} {product}".strip())
        if pid in risky:
            label, sev = risky[pid]
            out.append(Finding(title=f"Exposed {label} service on port {pid}", severity=sev,
                               category="network", target=f"{target.host}:{pid}",
                               description=f"nmap found {label} exposed; confirm it must be internet-reachable.",
                               recommendation="Firewall internal services; require VPN/allowlist.",
                               evidence=f"{pid}/{sname} {product}".strip(), confidence="high"))
    if open_ports:
        out.append(Finding(title="Open ports / services", severity=Severity.INFO, category="network",
                           target=target.host, description="nmap service inventory.",
                           evidence="; ".join(open_ports[:40]), confidence="high"))
    return out


def run_wpscan(runner, target: Target, **_) -> list:
    res = runner.run("wpscan", ["--url", target.url, "--format", "json", "--no-banner",
                                "--random-user-agent", "--disable-tls-checks"],
                     target=target, intensity=Intensity.ACTIVE, timeout=900)
    if not res.ok:
        return []
    try:
        data = json.loads(res.stdout)
    except Exception:
        return _raw_finding("wpscan", target.url, res)
    out = []

    def emit_vulns(vulns, context):
        for v in vulns or []:
            title = v.get("title", "WordPress vulnerability")
            refs = []
            r = v.get("references", {}) or {}
            for key in ("cve", "url"):
                vals = r.get(key) or []
                refs += [("https://nvd.nist.gov/vuln/detail/CVE-" + x) if key == "cve" else x for x in vals]
            out.append(Finding(title=f"[wpscan] {context}: {title}", severity=Severity.HIGH,
                               category="cms", target=target.url, description=f"Known vulnerability in {context}.",
                               recommendation="Update the affected WordPress core/plugin/theme.",
                               references=refs[:6], confidence="high"))

    version = (data.get("version") or {})
    emit_vulns(version.get("vulnerabilities"), f"WordPress core {version.get('number','')}")
    for pname, pdata in (data.get("plugins") or {}).items():
        emit_vulns(pdata.get("vulnerabilities"), f"plugin {pname}")
    for tname, tdata in (data.get("themes") or {}).items():
        emit_vulns(tdata.get("vulnerabilities"), f"theme {tname}")
    for key, item in (data.get("interesting_findings") and
                      {i: f for i, f in enumerate(data["interesting_findings"])} or {}).items():
        out.append(Finding(title=f"[wpscan] {item.get('type','finding')}", severity=Severity.INFO,
                           category="cms", target=item.get("url", target.url),
                           description="; ".join(item.get("to_s", "").splitlines())[:300], confidence="medium"))
    return out


def run_ffuf(runner, target: Target, config=None, **_) -> list:
    wl = _ensure_wordlist(config)
    outfile = os.path.join((config.output_dir if config else "."), "ffuf-last.json")
    res = runner.run("ffuf", ["-u", target.origin + "/FUZZ", "-w", wl, "-mc",
                              "200,204,301,302,307,401,403", "-of", "json", "-o", outfile, "-s", "-t", "20"],
                     target=target, intensity=Intensity.ACTIVE, timeout=600)
    if not res.available:
        return []
    out = []
    try:
        with open(outfile, encoding="utf-8") as fh:
            data = json.load(fh)
        hits = [r for r in data.get("results", [])]
        for r in hits[:60]:
            out.append(Finding(title=f"[ffuf] discovered /{r.get('input',{}).get('FUZZ','')}",
                               severity=Severity.INFO, category="discovery",
                               target=r.get("url", target.url),
                               description=f"status {r.get('status')}, {r.get('length')} bytes",
                               evidence=f"HTTP {r.get('status')}", confidence="high"))
    except Exception:
        return _raw_finding("ffuf", target.url, res)
    return out


def run_gobuster(runner, target: Target, config=None, **_) -> list:
    wl = _ensure_wordlist(config)
    res = runner.run("gobuster", ["dir", "-u", target.origin, "-w", wl, "-q", "-t", "20",
                                  "-k", "--no-error"],
                     target=target, intensity=Intensity.ACTIVE, timeout=600)
    if not res.ok:
        return []
    out = []
    for line in res.stdout.splitlines():
        m = re.search(r"(/\S+)\s+\(Status:\s*(\d+)\)", line)
        if m:
            out.append(Finding(title=f"[gobuster] discovered {m.group(1)}", severity=Severity.INFO,
                               category="discovery", target=target.origin + m.group(1),
                               evidence=f"HTTP {m.group(2)}", confidence="high"))
    return out[:60]


def run_sqlmap(runner, target: Target, intel=None, config=None, **_) -> list:
    urls = _param_urls(intel, target)
    out = []
    for url in urls[:4]:
        res = runner.run("sqlmap", ["-u", url, "--batch", "--level=1", "--risk=1", "--smart",
                                    "--flush-session", "--disable-coloring", "--technique=BEUST",
                                    "--output-dir=" + os.path.join((config.output_dir if config else "."), "sqlmap")],
                         target=target, intensity=Intensity.AGGRESSIVE, timeout=900)
        if not res.ok:
            continue
        txt = res.stdout
        if re.search(r"is vulnerable|sqlmap identified the following injection|Parameter: .* \((GET|POST)\)", txt):
            m = re.search(r"Parameter:\s*([^\s(]+)", txt)
            param = m.group(1) if m else "?"
            out.append(Finding(title=f"[sqlmap] SQL injection confirmed ({param})", severity=Severity.CRITICAL,
                               category="injection", target=url,
                               description="sqlmap confirmed an injectable parameter.",
                               recommendation="Use parameterised queries / prepared statements; validate input.",
                               cwe="CWE-89", evidence=_grep(txt, r"Parameter:.*"), confidence="confirmed"))
    return out


def run_dalfox(runner, target: Target, intel=None, **_) -> list:
    urls = _param_urls(intel, target)
    out = []
    for url in urls[:8]:
        res = runner.run("dalfox", ["url", url, "--format", "json", "--silence",
                                    "--skip-bav", "--timeout", "10", "--no-spinner"],
                         target=target, intensity=Intensity.AGGRESSIVE, timeout=400)
        if not res.ok or not res.stdout.strip():
            continue
        try:
            items = json.loads(res.stdout)
            if isinstance(items, dict):
                items = [items]
        except Exception:
            items = []
            for line in res.stdout.splitlines():
                line = line.strip()
                if line.startswith("{"):
                    try:
                        items.append(json.loads(line))
                    except Exception:
                        pass
        for it in items:
            kind = it.get("type", "")
            sev = Severity.HIGH if kind in ("V", "verified") else Severity.MEDIUM
            out.append(Finding(title=f"[dalfox] XSS ({kind or 'reflected'})", severity=sev,
                               category="injection", target=it.get("data", url),
                               description="dalfox flagged a cross-site scripting vector.",
                               recommendation="Context-encode output; add CSP.", cwe="CWE-79",
                               evidence=str(it.get("poc") or it.get("data") or "")[:200],
                               confidence="high" if sev == Severity.HIGH else "medium"))
    return out


def run_tls_scanner(runner, target: Target, **_) -> list:
    if runner.is_available("sslyze"):
        res = runner.run("sslyze", ["--quiet", f"{target.host}:{target.port}"],
                         target=target, intensity=Intensity.SAFE, timeout=300)
    elif runner.is_available("testssl.sh"):
        res = runner.run("testssl.sh", ["--quiet", "--color", "0", f"{target.host}:{target.port}"],
                         target=target, intensity=Intensity.SAFE, timeout=400)
    else:
        return []
    if not res.ok:
        return []
    out = []
    for line in res.stdout.splitlines():
        if re.search(r"VULNERABLE|NOT ok|insecure|weak", line, re.I) and len(line.strip()) < 200:
            out.append(Finding(title="[tls-scanner] " + line.strip()[:80], severity=Severity.MEDIUM,
                               category="transport", target=f"{target.host}:{target.port}",
                               evidence=line.strip()[:200], confidence="medium"))
    return out[:20]


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def _ensure_wordlist(config) -> str:
    out_dir = config.output_dir if config else "."
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, "wraith-wordlist.txt")
    if not os.path.exists(path):
        words = [p.rstrip("/") for p in (COMMON_PATHS + SENSITIVE_FILES)]
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(dict.fromkeys(words)))
    return path


def _param_urls(intel, target) -> list:
    urls = (intel or {}).get("crawl", {}).get("param_urls", []) if intel else []
    return urls or ([target.url] if "?" in target.url else [])


def _grep(text, pattern) -> str:
    m = re.search(pattern, text)
    return m.group(0)[:200] if m else ""


# adapter dispatch table keyed by tool name
ADAPTERS = {
    "nuclei": run_nuclei,
    "nmap": run_nmap,
    "wpscan": run_wpscan,
    "ffuf": run_ffuf,
    "gobuster": run_gobuster,
    "sqlmap": run_sqlmap,
    "dalfox": run_dalfox,
    "sslyze": run_tls_scanner,
    "testssl.sh": run_tls_scanner,
}
