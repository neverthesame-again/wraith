"""ScopeGuard — the default-deny authorization gate.

Design rules (non-negotiable, enforced engine-wide):

  * Default-deny allowlist. If a target does not match a registered rule, no
    packet is ever sent to it. There is deliberately no "scan everything" mode.
  * Any direct contact (SAFE and above) requires the target to be *in scope*.
  * ACTIVE / AGGRESSIVE testing additionally requires the matching rule to be
    *authorized* — i.e. the operator explicitly attested they own the target or
    hold written permission to test it. Registering authorization records the
    attestation text + timestamp in the audit log.

Every outbound request in tools/native.py calls ScopeGuard.check() first, so
these guarantees hold no matter which agent or module initiates traffic.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import time
from dataclasses import dataclass, field
from typing import Optional

from .models import Intensity, Target


class ScopeViolation(Exception):
    """Raised when a target is not in the registered scope."""


class AuthorizationRequired(Exception):
    """Raised when active testing is attempted on an in-scope but unauthorized target."""


@dataclass
class ScopeRule:
    pattern: str                      # host glob ("*.example.com"), exact host, CIDR, or IP
    ports: Optional[list] = None      # None => any port
    authorized: bool = False
    attestation: str = ""
    added_at: float = field(default_factory=time.time)

    def matches_host(self, host: str, ip: Optional[str] = None) -> bool:
        # CIDR / IP rule?
        try:
            net = ipaddress.ip_network(self.pattern, strict=False)
            for cand in (ip, host):
                if not cand:
                    continue
                try:
                    if ipaddress.ip_address(cand) in net:
                        return True
                except ValueError:
                    continue
            return False
        except ValueError:
            pass  # not an IP/CIDR -> treat as host glob
        h = (host or "").lower().rstrip(".")
        pat = self.pattern.lower().rstrip(".")
        return fnmatch.fnmatch(h, pat)

    def matches_port(self, port: int) -> bool:
        return self.ports is None or port in self.ports

    def to_dict(self) -> dict:
        return {
            "pattern": self.pattern,
            "ports": self.ports,
            "authorized": self.authorized,
            "attestation": self.attestation,
            "added_at": self.added_at,
        }


class ScopeGuard:
    def __init__(self) -> None:
        self.rules: list[ScopeRule] = []

    # -- registration --------------------------------------------------------
    def register(self, pattern: str, authorized: bool = False,
                 attestation: str = "", ports: Optional[list] = None) -> ScopeRule:
        pattern = pattern.strip()
        # Strip scheme/path if a URL was passed.
        if "://" in pattern:
            t = Target.parse(pattern)
            pattern = t.host
            if t.port not in (80, 443) and ports is None:
                ports = [t.port]
        if authorized and not attestation:
            attestation = "operator attested ownership / written permission to test"
        rule = ScopeRule(pattern=pattern, ports=ports,
                         authorized=authorized, attestation=attestation)
        self.rules.append(rule)
        return rule

    # -- lookups -------------------------------------------------------------
    def _match(self, target: Target) -> Optional[ScopeRule]:
        for r in self.rules:
            if r.matches_host(target.host, target.ip) and r.matches_port(target.port):
                return r
        return None

    def in_scope(self, target: Target) -> bool:
        return self._match(target) is not None

    def is_authorized(self, target: Target) -> bool:
        r = self._match(target)
        return bool(r and r.authorized)

    def max_intensity(self, target: Target) -> Optional[Intensity]:
        """Highest intensity permitted for this target, or None if out of scope."""
        r = self._match(target)
        if r is None:
            return None
        return Intensity.AGGRESSIVE if r.authorized else Intensity.SAFE

    # -- enforcement ---------------------------------------------------------
    def check(self, target: Target, intensity: Intensity) -> ScopeRule:
        """Raise ScopeViolation / AuthorizationRequired if this contact is not
        permitted. Returns the matching rule on success."""
        r = self._match(target)
        if r is None:
            raise ScopeViolation(
                f"{target.host}:{target.port} is not in the registered scope "
                f"(default-deny). Register it before any contact."
            )
        if intensity >= Intensity.ACTIVE and not r.authorized:
            raise AuthorizationRequired(
                f"Active testing of {target.host} requires an AUTHORIZED scope "
                f"entry. Re-register it attesting you own it or hold written "
                f"permission to test it."
            )
        return r

    def allows(self, target: Target, intensity: Intensity) -> bool:
        try:
            self.check(target, intensity)
            return True
        except (ScopeViolation, AuthorizationRequired):
            return False

    def summary(self) -> list:
        return [r.to_dict() for r in self.rules]
