"""Overseer — the top-level coordinator (the C2 of the agent hierarchy).

Validates scope, caps intensity to what the operator is authorized for, then
drives: preflight -> (per target) Analyst -> Architect[-> Attackers] -> Reporter.
"""
from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor

from ..agents.analyst import Analyst
from ..agents.architect import Architect
from ..agents.reporter import Reporter
from .audit import AuditLog
from .authn import Authenticator
from .events import (
    ENGAGEMENT_DONE,
    ENGAGEMENT_ERROR,
    ENGAGEMENT_START,
    SCOPE_REGISTERED,
    TOOLS,
    Event,
    EventBus,
)
from .models import AgentNode, Engagement, Intensity, Target
from ..tools.native import HttpClient
from ..tools.registry import ToolRunner, inventory


def _engagement_id() -> str:
    return "wr-" + format(int(time.time()) % 0xFFFFFF, "06x")


class Overseer:
    def __init__(self, targets, scope, config, intensity: Intensity,
                 bus: EventBus | None = None, audit: AuditLog | None = None):
        self.targets = [t if isinstance(t, Target) else Target.parse(t) for t in targets]
        self.scope = scope
        self.config = config
        self.requested_intensity = Intensity.parse(intensity)
        self.bus = bus or EventBus()
        self.id = _engagement_id()
        self.audit = audit or AuditLog(
            f"{config.output_dir.rstrip('/')}/audit-{self.id}.jsonl", self.bus)

    # -----------------------------------------------------------------------
    def run(self):
        import os
        os.makedirs(self.config.output_dir, exist_ok=True)

        # resolve IPs so CIDR scope rules can match
        for t in self.targets:
            t.ip = None

        in_scope = [t for t in self.targets if self.scope.in_scope(t)]
        rejected = [t for t in self.targets if t not in in_scope]
        for t in rejected:
            self.bus.log("overseer", f"REFUSED (out of scope): {t.url}", level="error")
            self.audit.record("scope.refused", target=t.url)
        if not in_scope:
            self.bus.emit(Event(ENGAGEMENT_ERROR, {
                "id": self.id,
                "error": "No targets are in the registered scope. Register & authorize a scope first.",
            }))
            return None, {}, None

        # cap intensity to what the primary target is authorized for
        cap = self.scope.max_intensity(in_scope[0]) or Intensity.SAFE
        effective = min(self.requested_intensity, cap)
        downgraded = effective < self.requested_intensity

        ctx = Engagement(
            id=self.id, targets=in_scope, intensity=effective,
            config=self.config, scope=self.scope, bus=self.bus, audit=self.audit,
        )
        ctx.pool = ThreadPoolExecutor(max_workers=self.config.concurrency,
                                      thread_name_prefix="wraith")
        ctx.http = HttpClient(self.config, self.scope, self.audit, self.bus)
        ctx.runner = ToolRunner(self.scope, self.audit, self.bus, self.config)

        overseer = ctx.register_agent(AgentNode(
            id=ctx.next_id("ovr"), name="Overseer", role="overseer", parent=None,
            state="active", specialization="command"))

        self.audit.record("engagement.start", id=self.id,
                          targets=[t.url for t in in_scope], intensity=effective.name)
        self.bus.emit(Event(ENGAGEMENT_START, {
            "id": self.id,
            "targets": [t.url for t in in_scope],
            "intensity": effective.name.lower(),
            "requested_intensity": self.requested_intensity.name.lower(),
            "config": self.config.to_dict(),
        }))
        self.bus.emit(Event(SCOPE_REGISTERED, {"scope": self.scope.summary()}))
        self.bus.emit(Event(TOOLS, {"inventory": inventory()}))
        if downgraded:
            self.bus.log("overseer",
                         f"intensity downgraded {self.requested_intensity.name} -> {effective.name} "
                         f"(primary target is not authorized for active testing)", level="warn")

        report, paths = None, {}
        try:
            ctx.set_phase("preflight", "Scope validated · tooling inventoried")
            Authenticator(ctx).establish()   # no-op unless an auth mode is configured
            for target in in_scope:
                Analyst(ctx, target, parent=overseer.id).run()
                Architect(ctx, target, parent=overseer.id).run()
            report, paths = Reporter(ctx, parent=overseer.id).run()
            ctx.set_phase("complete", "Engagement complete")
            ctx.set_agent_state(overseer.id, "done")
            self.bus.emit(Event(ENGAGEMENT_DONE, {
                "id": self.id,
                "paths": paths,
                "findings": len(ctx.findings),
                "duration_s": round(ctx.elapsed(), 1),
                "report": report,
            }))
            self.audit.record("engagement.done", id=self.id, findings=len(ctx.findings))
        except Exception as exc:  # pragma: no cover - defensive
            self.bus.emit(Event(ENGAGEMENT_ERROR, {"id": self.id, "error": str(exc)}))
            self.audit.record("engagement.error", id=self.id, error=str(exc))
            raise
        finally:
            ctx.pool.shutdown(wait=True)
        return report, paths, ctx


def run_engagement(targets, scope, config, intensity=Intensity.SAFE, bus=None, audit=None):
    return Overseer(targets, scope, config, intensity, bus=bus, audit=audit).run()
