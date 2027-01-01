"""WRAITH command-line interface.

    python -m wraith tools
    python -m wraith scan https://your-app.example --authorize --intensity active
    python -m wraith serve --port 8787
"""
from __future__ import annotations

import argparse
import os
import sys

from . import BANNER, __version__
from .core.config import Config
from .core.events import (
    AGENT_SPAWNED,
    ENGAGEMENT_DONE,
    ENGAGEMENT_ERROR,
    ENGAGEMENT_PHASE,
    ENGAGEMENT_START,
    FINDING,
    LOG,
    PLAN_READY,
    REPORT_READY,
    TOOLS,
    EventBus,
)
from .core.models import Intensity, Severity
from .core.orchestrator import run_engagement
from .core.scope import ScopeGuard
from .tools.registry import inventory


# ---- ANSI ------------------------------------------------------------------
def _init_output():
    """Make stdout Unicode-tolerant so the glyphs/box-drawing in the renderer
    never raise (and get silently swallowed by the bus) when the console or a
    redirected file is a legacy codepage (e.g. Windows cp1252)."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    if os.name == "nt":
        os.system("")  # enables VT (ANSI colour) processing on modern Windows terminals


def _enable_colors():
    _init_output()


class C:
    R = "\033[0m"; B = "\033[1m"; D = "\033[2m"
    GREEN = "\033[38;5;47m"; CYAN = "\033[38;5;51m"; DIM = "\033[38;5;245m"
    SEV = {5: "\033[38;5;245m"}


SEV_COLOR = {
    Severity.CRITICAL: "\033[38;5;198m", Severity.HIGH: "\033[38;5;208m",
    Severity.MEDIUM: "\033[38;5;221m", Severity.LOW: "\033[38;5;84m",
    Severity.INFO: "\033[38;5;45m",
}
ROLE_INDENT = {"overseer": 0, "analyst": 1, "architect": 1, "reporter": 1,
               "attacker": 2, "worker": 3}


class ConsoleRenderer:
    def __init__(self, bus: EventBus, verbose: bool = False):
        self.verbose = verbose
        bus.subscribe(self._on)

    def _p(self, s=""):
        print(s, flush=True)

    def _on(self, ev):
        d = ev.data
        t = ev.type
        if t == ENGAGEMENT_START:
            self._p(f"{C.GREEN}{C.B}▶ engagement {d['id']}{C.R} "
                    f"{C.DIM}· {', '.join(d['targets'])} · intensity={d['intensity']}{C.R}")
        elif t == TOOLS:
            avail = [n for n, m in d["inventory"].items() if m["available"]]
            self._p(f"{C.DIM}  external tools: {len(avail)} available"
                    f"{(' (' + ', '.join(avail) + ')') if avail else ' — native checks only'}{C.R}")
        elif t == ENGAGEMENT_PHASE:
            self._p(f"\n{C.CYAN}{C.B}══ {d['phase'].upper()}{C.R} {C.DIM}{d.get('detail','')}{C.R}")
        elif t == AGENT_SPAWNED:
            ind = "  " * ROLE_INDENT.get(d["role"], 1)
            glyph = {"overseer": "◆", "analyst": "⬡", "architect": "⬢",
                     "attacker": "▲", "worker": "·", "reporter": "■"}.get(d["role"], "•")
            self._p(f"{C.DIM}{ind}{glyph} {d['role']}:{C.R} {d['name']}")
        elif t == PLAN_READY:
            self._p(f"{C.CYAN}  plan: {len(d['plan'])} operators{C.R}")
        elif t == FINDING:
            sev = Severity(d["severity"])
            col = SEV_COLOR[sev]
            self._p(f"  {col}{C.B}[{sev.name:<8}]{C.R} {d['title']} {C.DIM}→ {d['target']}{C.R}")
        elif t == LOG and (self.verbose or d.get("level") in ("warn", "error")):
            col = {"warn": "\033[38;5;221m", "error": "\033[38;5;198m"}.get(d.get("level"), C.DIM)
            self._p(f"{col}    {d['source']}: {d['message']}{C.R}")
        elif t == REPORT_READY:
            c = d["counts"]
            self._p(f"\n{C.GREEN}{C.B}✔ report · grade {d['grade']} · score {d['risk_score']}/100{C.R}")
            self._p(f"{C.DIM}  C:{c['CRITICAL']} H:{c['HIGH']} M:{c['MEDIUM']} "
                    f"L:{c['LOW']} I:{c['INFO']}{C.R}")
            for kind, p in d["paths"].items():
                self._p(f"{C.DIM}  {kind:<8} {p}{C.R}")
        elif t == ENGAGEMENT_ERROR:
            self._p(f"{SEV_COLOR[Severity.CRITICAL]}✖ {d['error']}{C.R}")


# ---- commands --------------------------------------------------------------
def cmd_tools(args):
    inv = inventory()
    print(f"{C.B}External tool inventory{C.R}")
    for name, m in inv.items():
        mark = f"{C.GREEN}✔{C.R}" if m["available"] else f"{C.DIM}✗{C.R}"
        print(f"  {mark} {name:<13} {C.DIM}{m['category']:<10} {m['desc']}{C.R}")
    avail = sum(1 for m in inv.values() if m["available"])
    print(f"\n{avail}/{len(inv)} installed. Missing tools are simply skipped; "
          f"native checks always run.")
    return 0


def _build_auth(args) -> dict:
    """Translate the --auth-*/--login-* flags into a core.authn auth dict."""
    auth: dict = {}
    if args.login_url:
        auth = {"mode": "form", "login_url": args.login_url,
                "username": args.login_user or "", "password": args.login_pass or "",
                "user_field": args.login_user_field, "pass_field": args.login_pass_field}
        if args.login_success:
            auth["success"] = args.login_success
    elif args.auth_bearer:
        auth = {"mode": "bearer", "token": args.auth_bearer}
    elif args.auth_basic:
        user, _, pw = args.auth_basic.partition(":")
        auth = {"mode": "basic", "username": user, "password": pw}
    elif args.auth_cookie:
        auth = {"mode": "cookie", "cookie": args.auth_cookie}
    if args.auth_verify_url:
        auth.setdefault("mode", "none")
        auth["verify_url"] = args.auth_verify_url
        if args.auth_verify:
            auth["verify_indicator"] = args.auth_verify
    return auth


def cmd_scan(args):
    _enable_colors()
    print(f"{C.GREEN}{BANNER}{C.R}")
    intensity = Intensity.parse(args.intensity)
    auth = _build_auth(args)
    extra_headers: dict = {}
    for h in (args.auth_header or []):
        if ":" in h:
            name, val = h.split(":", 1)
            extra_headers[name.strip()] = val.strip()
    config = Config.load(args.config, output_dir=args.out, rps=args.rps,
                         concurrency=args.concurrency,
                         enable_external_tools=not args.no_external,
                         auth=auth or None, extra_headers=extra_headers or None)
    scope = ScopeGuard()
    from .core.models import Target
    target_host = Target.parse(args.target).host
    patterns = args.scope or [target_host]
    for pat in patterns:
        scope.register(pat, authorized=args.authorize, attestation=args.attest or "")

    if intensity >= Intensity.ACTIVE and not args.authorize:
        print(f"{C.DIM}note: --intensity {args.intensity} needs --authorize "
              f"(attesting you own / may test the target). Running SAFE checks only.{C.R}\n")
    if config.auth.get("mode", "none") not in ("none", ""):
        print(f"{C.DIM}auth: {config.auth['mode']} session will be established before recon.{C.R}")

    bus = EventBus()
    ConsoleRenderer(bus, verbose=args.verbose)
    report, paths, _ = run_engagement([args.target], scope, config, intensity=intensity, bus=bus)
    if report is None:
        return 2

    # CI gate: non-zero exit if a finding meets/exceeds the --fail-on severity
    if args.fail_on != "none":
        threshold = Severity.parse(args.fail_on)
        hit = any(cnt > 0 for name, cnt in report["counts"].items()
                  if Severity.parse(name) >= threshold)
        if hit:
            print(f"\n{SEV_COLOR[Severity.HIGH]}fail-on {args.fail_on}: threshold met "
                  f"— exit code 3{C.R}")
            return 3
    return 0


def cmd_serve(args):
    from .api.server import serve
    serve(host=args.host, port=args.port, output_dir=args.out)
    return 0


def build_parser():
    p = argparse.ArgumentParser(prog="wraith", description="WRAITH — multi-agent security assessment framework")
    p.add_argument("--version", action="version", version=f"WRAITH {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    t = sub.add_parser("tools", help="list external tool availability")
    t.set_defaults(func=cmd_tools)

    s = sub.add_parser("scan", help="run an assessment against an authorized target")
    s.add_argument("target", help="URL or host to assess (must be yours / authorized)")
    s.add_argument("--scope", nargs="*", help="scope patterns (default: the target host). "
                                              "Globs like *.example.com and CIDRs are supported.")
    s.add_argument("--authorize", action="store_true",
                   help="attest you own or have written permission to test the scope (enables active testing)")
    s.add_argument("--attest", default="", help="free-text attestation recorded in the audit log")
    s.add_argument("--intensity", default="safe", choices=["safe", "active", "aggressive"])
    s.add_argument("--out", default="./wraith-out", help="output directory")
    s.add_argument("--rps", type=float, default=4.0, help="global requests-per-second ceiling")
    s.add_argument("--concurrency", type=int, default=6)
    s.add_argument("--no-external", action="store_true", help="disable external OSS tools")
    s.add_argument("--config", default=None, help="optional YAML config file")
    s.add_argument("--fail-on", default="none",
                   choices=["none", "info", "low", "medium", "high", "critical"],
                   help="exit code 3 if a finding at or above this severity is found (for CI)")
    # --- authenticated scanning ---
    ag = s.add_argument_group("authentication (test behind a login)")
    ag.add_argument("--auth-bearer", metavar="TOKEN", help="send 'Authorization: Bearer <token>'")
    ag.add_argument("--auth-basic", metavar="USER:PASS", help="HTTP Basic credentials")
    ag.add_argument("--auth-cookie", metavar="COOKIE", help="raw Cookie header from a logged-in session")
    ag.add_argument("--auth-header", action="append", metavar='"Name: Value"',
                    help="extra header on every request (repeatable), e.g. an API key")
    ag.add_argument("--login-url", metavar="URL", help="form-login endpoint (enables form auth)")
    ag.add_argument("--login-user", metavar="USER", help="username for form login")
    ag.add_argument("--login-pass", metavar="PASS", help="password for form login")
    ag.add_argument("--login-user-field", default="username", help="username field name (default: username)")
    ag.add_argument("--login-pass-field", default="password", help="password field name (default: password)")
    ag.add_argument("--login-success", metavar="STR", help="string that confirms a successful login")
    ag.add_argument("--auth-verify-url", metavar="URL", help="authed-only URL used to verify the session")
    ag.add_argument("--auth-verify", metavar="STR", help="string expected on the verify URL when logged in")
    s.add_argument("-v", "--verbose", action="store_true")
    s.set_defaults(func=cmd_scan)

    sv = sub.add_parser("serve", help="run the API + Three.js command center")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8787)
    sv.add_argument("--out", default="./wraith-out")
    sv.set_defaults(func=cmd_serve)
    return p


def main(argv=None):
    _init_output()
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        print("\ninterrupted.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
