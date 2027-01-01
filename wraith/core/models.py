"""Core data models shared across the whole engine.

Nothing here imports Config / ScopeGuard / AuditLog / HttpClient at runtime
(those fields are typed ``Any``) so the dependency graph stays acyclic.
"""
from __future__ import annotations

import hashlib
import threading
import time
from dataclasses import asdict, dataclass, field
from enum import IntEnum
from typing import Any, Optional
from urllib.parse import urlsplit, urlunsplit

from .events import (
    AGENT_SPAWNED,
    AGENT_STATE,
    ENGAGEMENT_PHASE,
    FINDING,
    FINGERPRINT,
    Event,
    EventBus,
)


# ---------------------------------------------------------------------------
# enums
# ---------------------------------------------------------------------------
class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, v: Any) -> "Severity":
        if isinstance(v, Severity):
            return v
        if isinstance(v, int):
            return cls(max(0, min(4, v)))
        return {
            "info": cls.INFO, "informational": cls.INFO,
            "low": cls.LOW,
            "medium": cls.MEDIUM, "med": cls.MEDIUM, "moderate": cls.MEDIUM,
            "high": cls.HIGH,
            "critical": cls.CRITICAL, "crit": cls.CRITICAL,
        }.get(str(v).strip().lower(), cls.INFO)

    @property
    def color(self) -> str:
        return {0: "#5ad1ff", 1: "#49e0a0", 2: "#ffd24a", 3: "#ff8a3d", 4: "#ff3d6e"}[int(self)]

    @property
    def weight(self) -> int:
        # risk-score weighting
        return {0: 0, 1: 2, 2: 5, 3: 8, 4: 10}[int(self)]


class Intensity(IntEnum):
    """How hard WRAITH is allowed to push.

    PASSIVE     no direct contact with the target (reserved; conservative default
                still requires in-scope).
    SAFE        read-only requests + standard DAST config/header/TLS checks.
    ACTIVE      path probing, parameter discovery, reflection checks. Requires an
                *authorized* scope entry.
    AGGRESSIVE  external injection/fuzzing tools (sqlmap/dalfox/ffuf), login
                enumeration. Requires an *authorized* scope entry.
    """
    PASSIVE = 0
    SAFE = 1
    ACTIVE = 2
    AGGRESSIVE = 3

    @classmethod
    def parse(cls, v: Any) -> "Intensity":
        if isinstance(v, Intensity):
            return v
        if isinstance(v, int):
            return cls(max(0, min(3, v)))
        return {
            "passive": cls.PASSIVE,
            "safe": cls.SAFE,
            "active": cls.ACTIVE,
            "aggressive": cls.AGGRESSIVE, "aggr": cls.AGGRESSIVE,
        }.get(str(v).strip().lower(), cls.SAFE)


# ---------------------------------------------------------------------------
# target
# ---------------------------------------------------------------------------
@dataclass
class Target:
    raw: str
    scheme: str
    host: str
    port: int
    path: str = "/"
    url: str = ""
    ip: Optional[str] = None

    @classmethod
    def parse(cls, raw: str) -> "Target":
        raw = (raw or "").strip()
        if "://" not in raw:
            raw = "https://" + raw
        parts = urlsplit(raw)
        scheme = (parts.scheme or "https").lower()
        host = (parts.hostname or "").lower()
        port = parts.port or (443 if scheme == "https" else 80)
        path = parts.path or "/"
        url = urlunsplit((scheme, parts.netloc, path, parts.query, ""))
        return cls(raw=raw, scheme=scheme, host=host, port=port, path=path, url=url)

    @property
    def origin(self) -> str:
        return f"{self.scheme}://{self.host}" + (
            "" if self.port in (80, 443) else f":{self.port}"
        )

    def to_dict(self) -> dict:
        return asdict(self)


# ---------------------------------------------------------------------------
# findings / intel
# ---------------------------------------------------------------------------
@dataclass
class Finding:
    title: str
    severity: Severity
    category: str
    target: str
    description: str = ""
    evidence: str = ""
    recommendation: str = ""
    references: list[str] = field(default_factory=list)
    cwe: Optional[str] = None
    owasp: Optional[str] = None  # e.g. "A05:2021 Security Misconfiguration"
    confidence: str = "medium"  # low | medium | high | confirmed
    agent: str = ""
    module: str = ""
    created_at: float = field(default_factory=time.time)
    id: str = ""

    def __post_init__(self) -> None:
        self.severity = Severity.parse(self.severity)
        if not self.id:
            raw = f"{self.title}|{self.target}|{self.evidence[:160]}"
            self.id = hashlib.sha1(raw.encode("utf-8", "ignore")).hexdigest()[:12]

    @property
    def dedupe_key(self) -> str:
        return hashlib.sha1(
            f"{self.title}|{self.target}|{self.module}".encode("utf-8", "ignore")
        ).hexdigest()

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = int(self.severity)
        d["severity_label"] = self.severity.name
        d["color"] = self.severity.color
        return d


@dataclass
class TechSignature:
    name: str
    category: str
    version: Optional[str] = None
    confidence: str = "medium"
    evidence: str = ""
    cpe: Optional[str] = None

    @property
    def dedupe_key(self) -> str:
        return f"{self.category}:{self.name}".lower()

    def to_dict(self) -> dict:
        return asdict(self)


# ---------------------------------------------------------------------------
# agents / plan
# ---------------------------------------------------------------------------
@dataclass
class AttackerSpec:
    """A unit of work the Architect decides to stand up. This is the heart of the
    'self-building' behaviour: the roster of attackers is derived at runtime from
    what the Analyst actually fingerprinted, not hard-coded."""
    key: str
    name: str
    specialization: str
    modules: list[str] = field(default_factory=list)   # native check keys
    tools: list[str] = field(default_factory=list)      # external tool names
    priority: int = 50
    rationale: str = ""
    min_intensity: Intensity = Intensity.SAFE

    def to_dict(self) -> dict:
        d = asdict(self)
        d["min_intensity"] = self.min_intensity.name.lower()
        return d


@dataclass
class AgentNode:
    """A node in the live org chart the UI renders as a 3D graph."""
    id: str
    name: str
    role: str                    # overseer | analyst | architect | attacker | worker | reporter
    specialization: str = ""
    parent: Optional[str] = None
    state: str = "idle"          # idle | active | done | error
    meta: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


# ---------------------------------------------------------------------------
# engagement (the shared context object threaded through every agent)
# ---------------------------------------------------------------------------
@dataclass
class Engagement:
    id: str
    targets: list[Target]
    intensity: Intensity
    config: Any                   # core.config.Config
    scope: Any                    # core.scope.ScopeGuard
    bus: EventBus
    audit: Any                    # core.audit.AuditLog
    http: Any = None              # tools.native.HttpClient (set by orchestrator)
    started_at: float = field(default_factory=time.time)

    findings: list[Finding] = field(default_factory=list)
    fingerprints: list[TechSignature] = field(default_factory=list)
    intel: dict = field(default_factory=dict)
    roster: dict = field(default_factory=dict)         # id -> AgentNode
    plan: list[AttackerSpec] = field(default_factory=list)
    phase: str = "init"

    _counter: int = 0
    _lock: Any = field(default_factory=threading.Lock, repr=False)

    # -- id minting (deterministic, no RNG) ----------------------------------
    def next_id(self, prefix: str) -> str:
        with self._lock:
            self._counter += 1
            return f"{prefix}-{self._counter:03d}"

    # -- roster --------------------------------------------------------------
    def register_agent(self, node: AgentNode) -> AgentNode:
        with self._lock:
            self.roster[node.id] = node
        self.bus.emit(Event(AGENT_SPAWNED, node.to_dict()))
        self.audit.record("agent.spawned", agent=node.id, role=node.role,
                           name=node.name, parent=node.parent)
        return node

    def set_agent_state(self, agent_id: str, state: str, **meta: Any) -> None:
        with self._lock:
            node = self.roster.get(agent_id)
            if not node:
                return
            node.state = state
            if meta:
                node.meta.update(meta)
        self.bus.emit(Event(AGENT_STATE, {"id": agent_id, "state": state, "meta": meta}))

    # -- phase ---------------------------------------------------------------
    def set_phase(self, phase: str, detail: str = "") -> None:
        self.phase = phase
        self.bus.emit(Event(ENGAGEMENT_PHASE, {"phase": phase, "detail": detail}))
        self.audit.record("phase", phase=phase, detail=detail)

    # -- findings ------------------------------------------------------------
    def add_finding(self, finding: Finding) -> Finding:
        with self._lock:
            self.findings.append(finding)
        self.bus.emit(Event(FINDING, finding.to_dict()))
        self.audit.record("finding", id=finding.id, title=finding.title,
                          severity=finding.severity.name, target=finding.target,
                          module=finding.module)
        return finding

    # -- fingerprints --------------------------------------------------------
    def add_fingerprint(self, sig: TechSignature) -> Optional[TechSignature]:
        with self._lock:
            keys = {s.dedupe_key for s in self.fingerprints}
            if sig.dedupe_key in keys:
                return None
            self.fingerprints.append(sig)
        self.bus.emit(Event(FINGERPRINT, sig.to_dict()))
        return sig

    # -- convenience ---------------------------------------------------------
    @property
    def primary(self) -> Target:
        return self.targets[0]

    def elapsed(self) -> float:
        return time.time() - self.started_at
