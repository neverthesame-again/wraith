"""Analyst — reconnaissance & intelligence. Spawns scout workers that probe,
resolve DNS, crawl, and (if installed) run httpx/katana/arjun/subfinder/amass/
dnsx/gau, then fingerprints the technology stack the Architect will plan around.

Discovery tools that surface URLs or hidden parameters (katana, arjun, gau) feed
``intel["crawl"]["param_urls"]`` so the injection attackers (sqlmap, dalfox) have
real targets. Subdomain/OSINT tools (subfinder, amass, dnsx, gau) only engage for
public hostnames — they are meaningless against localhost / private IPs and are
skipped there.
"""
from __future__ import annotations

import ipaddress
import json
import os
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from ..core.agent import BaseAgent
from ..core.models import Finding, Intensity, Severity, Target
from ..knowledge import fingerprints as fp
from ..tools.native import Crawler


class Analyst(BaseAgent):
    role = "analyst"

    def __init__(self, ctx, target: Target, parent=None):
        super().__init__(ctx, "Analyst", specialization="recon", parent=parent)
        self.target = target

    def run(self) -> None:
        self.set_state("active")
        self.ctx.set_phase("recon", f"Profiling {self.target.host}")
        self.ctx.intel.setdefault("responses", [])

        self.run_workers([
            {"name": "Scout · HTTP probe", "fn": self._probe, "specialization": "http", "module": "recon"},
            {"name": "Scout · DNS", "fn": self._dns, "specialization": "dns", "module": "recon"},
            {"name": "Scout · Crawler", "fn": self._crawl, "specialization": "crawl", "module": "recon"},
            {"name": "Scout · httpx", "fn": self._httpx, "specialization": "httpx", "module": "recon"},
            {"name": "Scout · katana", "fn": self._katana, "specialization": "katana", "module": "recon"},
            {"name": "Scout · arjun", "fn": self._arjun, "specialization": "arjun", "module": "recon"},
            {"name": "Scout · subfinder", "fn": self._subfinder, "specialization": "subfinder", "module": "recon"},
            {"name": "Scout · amass", "fn": self._amass, "specialization": "amass", "module": "recon"},
            {"name": "Scout · dnsx", "fn": self._dnsx, "specialization": "dnsx", "module": "recon"},
            {"name": "Scout · gau", "fn": self._gau, "specialization": "gau", "module": "recon"},
        ])

        # merge everything the discovery workers found into the shared intel the
        # attackers read (done after the parallel join, so no races on intel).
        self._merge_discovered()

        # fingerprint everything we collected
        sigs = fp.fingerprint(self.ctx.intel.get("responses", []))
        for s in sigs:
            self.ctx.add_fingerprint(s)
        if sigs:
            summary = ", ".join(f"{s.name}" + (f" {s.version}" if s.version else "") for s in sigs)
            self.log(f"stack: {summary}")
            self.ctx.add_finding(Finding(
                title="Technology stack identified", severity=Severity.INFO, category="recon",
                target=self.target.url, description="Fingerprinted components (drives attacker selection).",
                evidence=summary[:400], agent=self.name, module="recon", confidence="high"))
        self.set_state("done")

    # -- workers -------------------------------------------------------------
    def _probe(self, w):
        urls = [self.target.url]
        if self.target.path != "/":
            urls.append(self.target.origin + "/")
        for u in urls:
            r = self.ctx.http.get(u, intensity=Intensity.SAFE)
            if r.ok:
                self.ctx.intel["responses"].append(r)
                w.log(f"{u} -> HTTP {r.status} ({r.raw_len} bytes)")
        return []

    def _dns(self, w):
        host = self.target.host
        ip = self.ctx.http.resolve(host)
        dns = {"host": host, "ip": ip, "records": {}}
        try:
            import dns.resolver  # optional (dnspython)
            for rtype in ("A", "AAAA", "MX", "NS", "TXT", "CNAME"):
                try:
                    ans = dns.resolver.resolve(host, rtype, lifetime=5)
                    dns["records"][rtype] = [r.to_text() for r in ans]
                except Exception:
                    pass
        except Exception:
            pass
        self.ctx.intel["dns"] = dns
        w.log(f"{host} -> {ip or 'unresolved'}")
        return []

    def _crawl(self, w):
        crawler = Crawler(self.ctx.http, self.ctx.config)
        result = crawler.crawl(self.target)
        param_urls: list = []
        for pg in result.get("pages", []):
            if "?" in pg["url"]:
                param_urls.append(pg["url"])
        for form in result.get("forms", []):
            if form.get("method", "get") == "get":
                names = [i["name"] for i in form.get("inputs", []) if i.get("name")]
                if names:
                    action = form.get("resolved_action") or self.target.url
                    sp = urlsplit(action)
                    q = urlencode({n: "1" for n in names})
                    param_urls.append(urlunsplit((sp.scheme, sp.netloc, sp.path, q, "")))
        result["param_urls"] = _dedup_param_urls(param_urls)
        self.ctx.intel["crawl"] = result
        w.log(f"crawled {len(result.get('pages', []))} pages, "
              f"{len(result.get('forms', []))} forms, {len(result['param_urls'])} parameterised URLs")
        return []

    def _httpx(self, w):
        if self.ctx.intensity < Intensity.ACTIVE or not self.ctx.runner.is_available("httpx"):
            return []
        res = self.ctx.runner.run("httpx", ["-u", self.target.url, "-json", "-silent",
                                            "-tech-detect", "-status-code", "-title", "-server"],
                                 target=self.target, intensity=Intensity.ACTIVE, timeout=120)
        if res.ok and res.stdout.strip():
            for line in res.stdout.splitlines():
                try:
                    obj = json.loads(line)
                except Exception:
                    continue
                for tech in obj.get("tech", []) or obj.get("technologies", []) or []:
                    self.ctx.add_fingerprint(_sig_from_httpx(tech))
                w.log(f"httpx: {obj.get('status_code')} {obj.get('title','')[:60]}")
        return []

    def _katana(self, w):
        """JS-aware crawler — maps endpoints (incl. SPA/REST) and parameterised URLs."""
        if self.ctx.intensity < Intensity.ACTIVE or not self.ctx.runner.is_available("katana"):
            return []
        res = self.ctx.runner.run("katana", ["-u", self.target.url, "-silent", "-jc",
                                             "-d", "2", "-c", "10", "-rl", "20", "-timeout", "10"],
                                 target=self.target, intensity=Intensity.ACTIVE, timeout=300)
        if not res.ok:
            return []
        urls = [u.strip() for u in res.stdout.splitlines() if u.strip().startswith("http")]
        params = [u for u in urls if "?" in u]
        self.ctx.intel["katana"] = {"urls": urls, "param_urls": params}
        if urls:
            w.log(f"katana: {len(urls)} endpoints, {len(params)} parameterised")
            return [Finding(title=f"katana mapped {len(urls)} endpoints", severity=Severity.INFO,
                           category="recon", target=self.target.url,
                           description="Crawler (incl. JS) surfaced endpoints; parameterised ones feed injection testing.",
                           evidence=", ".join(params[:20] or urls[:20])[:400], confidence="high")]
        return []

    def _arjun(self, w):
        """Brute-forces hidden query parameters on seed endpoints -> feeds injection tools."""
        if self.ctx.intensity < Intensity.ACTIVE or not self.ctx.runner.is_available("arjun"):
            return []
        out = os.path.join(self.ctx.config.output_dir, "arjun.json")
        seeds = [self.target.url]
        for u in (self.ctx.intel.get("katana") or {}).get("urls", []):
            if "?" not in u and u not in seeds:
                seeds.append(u)
        found: list = []
        for url in seeds[:2]:
            res = self.ctx.runner.run("arjun", ["-u", url, "-oJ", out, "-q", "-t", "10"],
                                     target=self.target, intensity=Intensity.ACTIVE, timeout=150)
            if not res.ok or not os.path.exists(out):
                continue
            try:
                data = json.load(open(out, encoding="utf-8"))
            except Exception:
                data = None
            entries = []
            if isinstance(data, dict):
                entries = list(data.items())
            elif isinstance(data, list):
                entries = [(it.get("url", url), it) for it in data if isinstance(it, dict)]
            for u, info in entries:
                names = info.get("params") if isinstance(info, dict) else info
                names = [n for n in (names or []) if isinstance(n, str)]
                if names:
                    sp = urlsplit(u)
                    q = urlencode({n: "1" for n in names})
                    found.append(urlunsplit((sp.scheme, sp.netloc, sp.path, q, "")))
            try:
                os.remove(out)
            except Exception:
                pass
        self.ctx.intel["arjun"] = {"param_urls": _dedup_param_urls(found)}
        if found:
            w.log(f"arjun: {len(found)} endpoint(s) with hidden parameters")
            return [Finding(title=f"arjun discovered hidden parameters on {len(set(found))} endpoint(s)",
                           severity=Severity.LOW, category="discovery", target=self.target.url,
                           description="Undocumented query parameters, handed to sqlmap/dalfox for injection testing.",
                           evidence=", ".join(found[:15])[:400], confidence="medium")]
        return []

    def _subfinder(self, w):
        if self.ctx.intensity < Intensity.ACTIVE or not self.ctx.runner.is_available("subfinder"):
            return []
        if not _is_public_host(self.target.host):
            w.log("subfinder: skipped (non-public host)")
            return []
        res = self.ctx.runner.run("subfinder", ["-d", self.target.host, "-silent"],
                                 target=self.target, intensity=Intensity.ACTIVE, timeout=180)
        if res.ok:
            subs = [s.strip() for s in res.stdout.splitlines() if s.strip()]
            if subs:
                self.ctx.intel.setdefault("subdomains", []).extend(subs)
                w.log(f"subfinder: {len(subs)} subdomains")
                return [Finding(title=f"{len(subs)} subdomains discovered", severity=Severity.INFO,
                               category="recon", target=self.target.host,
                               description="Additional attack surface (each is a separate scope decision).",
                               evidence=", ".join(subs[:30]), confidence="high")]
        return []

    def _amass(self, w):
        if self.ctx.intensity < Intensity.ACTIVE or not self.ctx.runner.is_available("amass"):
            return []
        if not _is_public_host(self.target.host):
            w.log("amass: skipped (non-public host)")
            return []
        res = self.ctx.runner.run("amass", ["enum", "-passive", "-d", self.target.host],
                                 target=self.target, intensity=Intensity.ACTIVE, timeout=300)
        subs = [s.strip() for s in (res.stdout or "").splitlines() if s.strip() and "." in s] if res.ok else []
        self.ctx.intel["amass"] = {"subdomains": subs}
        if subs:
            w.log(f"amass: {len(subs)} subdomains (passive)")
            return [Finding(title=f"amass mapped {len(subs)} subdomains", severity=Severity.INFO,
                           category="recon", target=self.target.host,
                           description="Passive attack-surface mapping.",
                           evidence=", ".join(subs[:30])[:400], confidence="medium")]
        return []

    def _dnsx(self, w):
        if self.ctx.intensity < Intensity.ACTIVE or not self.ctx.runner.is_available("dnsx"):
            return []
        if not _is_public_host(self.target.host):
            w.log("dnsx: skipped (non-public host)")
            return []
        hosts = [self.target.host] + list(self.ctx.intel.get("subdomains", []))[:100]
        list_file = os.path.join(self.ctx.config.output_dir, "dnsx-hosts.txt")
        try:
            with open(list_file, "w", encoding="utf-8") as fh:
                fh.write("\n".join(dict.fromkeys(hosts)))
        except Exception:
            return []
        res = self.ctx.runner.run("dnsx", ["-l", list_file, "-silent", "-a", "-resp-only"],
                                 target=self.target, intensity=Intensity.ACTIVE, timeout=120)
        ips = [s.strip() for s in (res.stdout or "").splitlines() if s.strip()] if res.ok else []
        try:
            os.remove(list_file)
        except Exception:
            pass
        self.ctx.intel["dnsx"] = {"resolved": ips}
        if ips:
            w.log(f"dnsx: resolved {len(ips)} records")
        return []

    def _gau(self, w):
        if self.ctx.intensity < Intensity.ACTIVE or not self.ctx.runner.is_available("gau"):
            return []
        if not _is_public_host(self.target.host):
            w.log("gau: skipped (non-public host)")
            return []
        res = self.ctx.runner.run("gau", ["--subs", self.target.host],
                                 target=self.target, intensity=Intensity.ACTIVE, timeout=180)
        urls = [u.strip() for u in (res.stdout or "").splitlines() if u.strip().startswith("http")] if res.ok else []
        params = [u for u in urls if "?" in u]
        self.ctx.intel["gau"] = {"urls": urls, "param_urls": params}
        if urls:
            w.log(f"gau: {len(urls)} archived URLs, {len(params)} parameterised")
            return [Finding(title=f"gau recovered {len(urls)} historical URLs", severity=Severity.INFO,
                           category="recon", target=self.target.host,
                           description="Archived/known URLs (wayback/otx) expand the tested surface.",
                           evidence=", ".join(params[:20] or urls[:20])[:400], confidence="medium")]
        return []

    # -- post-join merge -----------------------------------------------------
    def _merge_discovered(self):
        crawl = self.ctx.intel.setdefault("crawl", {})
        merged = list(crawl.get("param_urls", []))
        for key in ("katana", "arjun", "gau"):
            merged += (self.ctx.intel.get(key) or {}).get("param_urls", [])
        crawl["param_urls"] = _dedup_param_urls(merged)
        subs = set(self.ctx.intel.get("subdomains", []))
        subs |= set((self.ctx.intel.get("amass") or {}).get("subdomains", []))
        if subs:
            self.ctx.intel["subdomains"] = sorted(subs)
        if crawl["param_urls"]:
            self.log(f"{len(crawl['param_urls'])} parameterised URLs available to injection tools")


def _dedup_param_urls(urls) -> list:
    """De-duplicate by (path, parameter-name-set) so one parameter isn't probed twice."""
    seen, uniq = set(), []
    for u in urls:
        sp = urlsplit(u)
        sig = (sp.netloc, sp.path, tuple(sorted(dict(parse_qsl(sp.query)).keys())))
        if sig in seen:
            continue
        seen.add(sig)
        uniq.append(u)
    return uniq


def _is_public_host(host: str) -> bool:
    """True for a routable public hostname/IP; False for localhost / private / reserved."""
    h = (host or "").split(":")[0].strip().lower()
    if not h or h == "localhost" or h.endswith(".localhost") or h.endswith(".local"):
        return False
    try:
        ip = ipaddress.ip_address(h)
        return not (ip.is_private or ip.is_loopback or ip.is_link_local or
                    ip.is_reserved or ip.is_multicast or ip.is_unspecified)
    except ValueError:
        return "." in h  # a domain name


def _sig_from_httpx(tech):
    from ..core.models import TechSignature
    if isinstance(tech, dict):
        return TechSignature(name=tech.get("name", "unknown"), category=tech.get("category", "tech"),
                             version=tech.get("version"), confidence="high", evidence="httpx")
    return TechSignature(name=str(tech), category="tech", confidence="high", evidence="httpx")
