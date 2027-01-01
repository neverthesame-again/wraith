"""Report assembly + renderers (JSON / Markdown / themed HTML)."""
from __future__ import annotations

import datetime as _dt
import html
import json
import os
import re

from ..core.models import Severity

SEV_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]


def _dedupe(findings: list) -> list:
    best: dict = {}
    for f in findings:
        k = f.dedupe_key
        cur = best.get(k)
        if cur is None or f.severity > cur.severity:
            best[k] = f
    return sorted(best.values(), key=lambda f: (-int(f.severity), f.category, f.title))


def _risk_score(counts: dict) -> int:
    score = (14 * counts.get("CRITICAL", 0) + 9 * counts.get("HIGH", 0)
             + 4 * counts.get("MEDIUM", 0) + 1.5 * counts.get("LOW", 0))
    return int(min(100, round(score)))


def _grade(counts: dict) -> tuple:
    if counts.get("CRITICAL"):
        return "F", "Critical exposure"
    if counts.get("HIGH", 0) >= 2:
        return "E", "Serious weaknesses"
    if counts.get("HIGH"):
        return "D", "Material weaknesses"
    if counts.get("MEDIUM", 0) >= 3:
        return "C", "Hardening needed"
    if counts.get("MEDIUM"):
        return "B", "Minor weaknesses"
    return "A", "Solid posture"


def build_report(ctx) -> dict:
    findings = _dedupe(ctx.findings)
    counts = {s.name: 0 for s in SEV_ORDER}
    for f in findings:
        counts[f.severity.name] += 1
    grade, posture = _grade(counts)
    tools_used = sorted({f.module for f in findings if f.module in
                         {"nuclei", "nmap", "wpscan", "ffuf", "gobuster", "sqlmap", "dalfox", "sslyze", "testssl.sh"}})
    started = _dt.datetime.utcfromtimestamp(ctx.started_at).strftime("%Y-%m-%d %H:%M:%SZ")
    return {
        "engagement_id": ctx.id,
        "generated": _dt.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%SZ"),
        "started": started,
        "duration_s": round(ctx.elapsed(), 1),
        "targets": [t.url for t in ctx.targets],
        "intensity": ctx.intensity.name.lower(),
        "scope": ctx.scope.summary(),
        "counts": counts,
        "total": len(findings),
        "risk_score": _risk_score(counts),
        "grade": grade,
        "posture": posture,
        "fingerprints": [s.to_dict() for s in ctx.fingerprints],
        "tools_used": tools_used,
        "agents": len(ctx.roster),
        "findings": [f.to_dict() for f in findings],
        "intel": {
            "dns": ctx.intel.get("dns"),
            "crawl_pages": len(ctx.intel.get("crawl", {}).get("pages", [])),
            "param_urls": len(ctx.intel.get("crawl", {}).get("param_urls", [])),
            "subdomains": ctx.intel.get("subdomains", []),
        },
    }


# ---------------------------------------------------------------------------
def render_markdown(r: dict) -> str:
    L = []
    L.append(f"# WRAITH Security Assessment Report\n")
    L.append(f"**Engagement:** `{r['engagement_id']}`  ")
    L.append(f"**Targets:** {', '.join(r['targets'])}  ")
    L.append(f"**Intensity:** {r['intensity']}  ")
    L.append(f"**Started:** {r['started']} · **Duration:** {r['duration_s']}s · **Generated:** {r['generated']}\n")
    L.append("## Executive summary\n")
    c = r["counts"]
    L.append(f"- **Risk grade:** {r['grade']} — {r['posture']}  ")
    L.append(f"- **Risk score:** {r['risk_score']}/100  ")
    L.append(f"- **Findings:** {r['total']} "
             f"(Critical {c['CRITICAL']}, High {c['HIGH']}, Medium {c['MEDIUM']}, Low {c['LOW']}, Info {c['INFO']})  ")
    L.append(f"- **Agents deployed:** {r['agents']} · **External tools used:** "
             f"{', '.join(r['tools_used']) or 'none (native checks only)'}\n")
    L.append("## Scope & authorization\n")
    for rule in r["scope"]:
        auth = "AUTHORIZED (active testing)" if rule["authorized"] else "passive/safe only"
        L.append(f"- `{rule['pattern']}` — {auth}" + (f" — _{rule['attestation']}_" if rule.get("attestation") else ""))
    L.append("")
    L.append("## Technology stack\n")
    if r["fingerprints"]:
        for s in r["fingerprints"]:
            v = f" {s['version']}" if s.get("version") else ""
            L.append(f"- {s['name']}{v} ({s['category']})")
    else:
        L.append("- (none fingerprinted)")
    L.append("\n## Findings\n")
    if not r["findings"]:
        L.append("No findings were produced.\n")
    for i, f in enumerate(r["findings"], 1):
        L.append(f"### {i}. [{f['severity_label']}] {f['title']}\n")
        L.append(f"- **Category:** {f['category']} · **Confidence:** {f['confidence']}"
                 + (f" · **{f['cwe']}**" if f.get("cwe") else "")
                 + (f" · {f['owasp']}" if f.get("owasp") else ""))
        L.append(f"- **Affected:** `{f['target']}`")
        if f.get("description"):
            L.append(f"- **Detail:** {f['description']}")
        if f.get("evidence"):
            L.append(f"- **Evidence:** `{f['evidence']}`")
        if f.get("recommendation"):
            L.append(f"- **Remediation:** {f['recommendation']}")
        if f.get("references"):
            L.append("- **References:** " + ", ".join(f["references"]))
        L.append("")
    L.append("---\n_Generated by WRAITH. Testing performed only against authorized, in-scope targets._")
    return "\n".join(L)


# ---------------------------------------------------------------------------
def render_html(r: dict) -> str:
    c = r["counts"]
    sev_colors = {"CRITICAL": "#ff3d6e", "HIGH": "#ff8a3d", "MEDIUM": "#ffd24a",
                  "LOW": "#49e0a0", "INFO": "#5ad1ff"}

    def chip(label, n):
        return (f'<span class="chip" style="--c:{sev_colors[label]}">'
                f'<b>{n}</b> {label.title()}</span>')

    chips = "".join(chip(s, c[s]) for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"])
    fp_rows = "".join(
        f"<li><b>{html.escape(s['name'])}</b>{(' ' + html.escape(str(s['version']))) if s.get('version') else ''}"
        f" <span class='dim'>· {html.escape(s['category'])}</span></li>"
        for s in r["fingerprints"]) or "<li class='dim'>none fingerprinted</li>"

    cards = []
    for f in r["findings"]:
        col = sev_colors.get(f["severity_label"], "#5ad1ff")
        refs = ("<div class='refs'>" + " · ".join(
            f"<a href='{html.escape(u)}' target='_blank' rel='noopener'>ref</a>" for u in f.get("references", [])
        ) + "</div>") if f.get("references") else ""
        cards.append(f"""
        <div class="card" style="--c:{col}">
          <div class="chead"><span class="sev" style="--c:{col}">{f['severity_label']}</span>
            <span class="ttl">{html.escape(f['title'])}</span>
            <span class="cat">{html.escape(f['category'])}</span></div>
          <div class="meta">{html.escape(f['target'])} · confidence {f['confidence']}{(' · ' + f['cwe']) if f.get('cwe') else ''}{(' · ' + html.escape(f['owasp'])) if f.get('owasp') else ''}</div>
          {f"<p>{html.escape(f['description'])}</p>" if f.get('description') else ''}
          {f"<pre>{html.escape(f['evidence'])}</pre>" if f.get('evidence') else ''}
          {f"<div class='rem'><b>Remediation.</b> {html.escape(f['recommendation'])}</div>" if f.get('recommendation') else ''}
          {refs}
        </div>""")
    scope_rows = "".join(
        f"<li><code>{html.escape(rule['pattern'])}</code> — "
        f"{'<b style=color:#ff8a3d>AUTHORIZED</b>' if rule['authorized'] else 'passive/safe'}</li>"
        for rule in r["scope"]) or "<li class='dim'>no scope recorded</li>"

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>WRAITH Report · {html.escape(r['engagement_id'])}</title>
<style>
:root{{--bg:#05080c;--panel:#0b1118;--ink:#d6f5e4;--dim:#6d8a86;--line:#15202b;--acc:#39ff9e}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--ink);
font:14px/1.6 ui-monospace,"JetBrains Mono",Menlo,Consolas,monospace}}
.wrap{{max-width:1040px;margin:0 auto;padding:32px 20px 80px}}
h1{{font-size:26px;letter-spacing:3px;margin:0 0 4px}}
.tag{{color:var(--acc)}} .dim{{color:var(--dim)}}
.grid{{display:grid;grid-template-columns:1.4fr 1fr;gap:16px;margin:22px 0}}
.panel{{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:18px}}
.score{{font-size:54px;font-weight:800;color:var(--acc);line-height:1}}
.grade{{font-size:40px;font-weight:800}}
.chip{{display:inline-block;border:1px solid var(--c);color:var(--c);border-radius:20px;
padding:3px 11px;margin:3px 6px 3px 0;font-size:12px}}
.card{{background:var(--panel);border:1px solid var(--line);border-left:4px solid var(--c);
border-radius:8px;padding:14px 16px;margin:12px 0}}
.chead{{display:flex;gap:10px;align-items:center;flex-wrap:wrap}}
.sev{{color:var(--c);border:1px solid var(--c);border-radius:4px;padding:1px 7px;font-size:11px;font-weight:700}}
.ttl{{font-weight:700}} .cat{{color:var(--dim);font-size:12px;margin-left:auto}}
.meta{{color:var(--dim);font-size:12px;margin:6px 0}}
pre{{background:#060a0e;border:1px solid var(--line);border-radius:6px;padding:8px 10px;
overflow:auto;color:#9fe8c4;font-size:12px}}
.rem{{border-top:1px dashed var(--line);margin-top:8px;padding-top:8px}}
.refs a{{color:var(--acc)}} ul{{margin:6px 0;padding-left:18px}}
a{{color:var(--acc)}} code{{color:#9fe8c4}}
.hr{{height:1px;background:var(--line);margin:24px 0}}
</style></head><body><div class="wrap">
<h1>// WRAITH <span class="tag">ASSESSMENT REPORT</span></h1>
<div class="dim">engagement {html.escape(r['engagement_id'])} · {html.escape(', '.join(r['targets']))} ·
intensity {r['intensity']} · {r['duration_s']}s · generated {r['generated']}</div>
<div class="grid">
  <div class="panel"><div class="dim">RISK POSTURE</div>
    <div style="display:flex;gap:24px;align-items:center;margin-top:8px">
      <div><div class="score">{r['risk_score']}</div><div class="dim">/100 risk score</div></div>
      <div><div class="grade" style="color:{'#ff3d6e' if r['grade'] in 'EF' else '#ffd24a' if r['grade'] in 'CD' else '#39ff9e'}">{r['grade']}</div><div class="dim">{html.escape(r['posture'])}</div></div>
    </div><div style="margin-top:14px">{chips}</div>
    <div class="dim" style="margin-top:10px">{r['total']} findings · {r['agents']} agents deployed ·
    tools: {html.escape(', '.join(r['tools_used']) or 'native only')}</div>
  </div>
  <div class="panel"><div class="dim">TECHNOLOGY STACK</div><ul>{fp_rows}</ul></div>
</div>
<div class="panel"><div class="dim">SCOPE &amp; AUTHORIZATION</div><ul>{scope_rows}</ul></div>
<div class="hr"></div>
<h2>Findings</h2>
{''.join(cards) if cards else '<div class="dim">No findings produced.</div>'}
<div class="hr"></div>
<div class="dim">Generated by WRAITH · testing performed only against authorized, in-scope targets ·
audit trail retained for this engagement.</div>
</div></body></html>"""


# ---------------------------------------------------------------------------
# SARIF 2.1.0 — for GitHub code scanning / CI ingestion
# ---------------------------------------------------------------------------
_SARIF_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning",
                "LOW": "note", "INFO": "note"}
_SARIF_SCORE = {"CRITICAL": "9.5", "HIGH": "8.0", "MEDIUM": "5.0", "LOW": "3.0", "INFO": "0.0"}


def _rule_id(f: dict) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", f["title"].lower()).strip("-")[:48] or "finding"
    return f"wraith/{f.get('category', 'general')}/{slug}"


def render_sarif(r: dict) -> str:
    try:
        from .. import __version__
    except Exception:
        __version__ = "0"
    rules: dict = {}
    results: list = []
    for f in r["findings"]:
        rid = _rule_id(f)
        label = f["severity_label"]
        if rid not in rules:
            tags = ["security", f.get("category", "general")]
            if f.get("cwe"):
                tags.append(f["cwe"])
            if f.get("owasp"):
                tags.append(f["owasp"].split()[0])  # e.g. "A05:2021"
            rules[rid] = {
                "id": rid,
                "name": re.sub(r"[^A-Za-z0-9]+", "", f["title"].title())[:60] or "Finding",
                "shortDescription": {"text": f["title"]},
                "fullDescription": {"text": (f.get("description") or f["title"])[:900]},
                "helpUri": (f.get("references") or ["https://owasp.org/www-project-top-ten/"])[0],
                "defaultConfiguration": {"level": _SARIF_LEVEL.get(label, "note")},
                "properties": {"security-severity": _SARIF_SCORE.get(label, "0.0"), "tags": tags},
            }
        msg = f["title"]
        if f.get("recommendation"):
            msg += "\nRemediation: " + f["recommendation"]
        results.append({
            "ruleId": rid,
            "level": _SARIF_LEVEL.get(label, "note"),
            "message": {"text": msg},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["target"]}}}],
            "partialFingerprints": {"wraithFindingId": f["id"]},
            "properties": {k: f[k] for k in ("severity_label", "confidence", "cwe", "owasp", "category")
                           if f.get(k)},
        })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "WRAITH",
                "version": str(__version__),
                "informationUri": "https://example.invalid/wraith",
                "rules": list(rules.values()),
            }},
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2, default=str)


# ---------------------------------------------------------------------------
def write_reports(ctx, report: dict) -> dict:
    out_dir = ctx.config.output_dir
    os.makedirs(out_dir, exist_ok=True)
    base = os.path.join(out_dir, f"report-{ctx.id}")
    paths = {}
    with open(base + ".json", "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, default=str)
    paths["json"] = os.path.abspath(base + ".json")
    with open(base + ".md", "w", encoding="utf-8") as fh:
        fh.write(render_markdown(report))
    paths["markdown"] = os.path.abspath(base + ".md")
    with open(base + ".html", "w", encoding="utf-8") as fh:
        fh.write(render_html(report))
    paths["html"] = os.path.abspath(base + ".html")
    with open(base + ".sarif", "w", encoding="utf-8") as fh:
        fh.write(render_sarif(report))
    paths["sarif"] = os.path.abspath(base + ".sarif")
    return paths
