"""Architect — consumes the Analyst's fingerprints, consults the playbook to
synthesise an attacker roster (the self-building step), then stands up one
Attacker agent per spec as its own children and drives the assessment phase.
"""
from __future__ import annotations

from ..core.agent import BaseAgent
from ..core.events import PLAN_READY, Event
from ..core.models import Target
from ..knowledge import playbook
from .attacker import Attacker


class Architect(BaseAgent):
    role = "architect"

    def __init__(self, ctx, target: Target, parent=None):
        super().__init__(ctx, "Architect", specialization="planning", parent=parent)
        self.target = target

    def run(self) -> list:
        self.set_state("active")
        self.ctx.set_phase("modeling", "Designing the attack plan")

        plan = playbook.build_plan(self.ctx)
        self.ctx.plan = plan
        self.ctx.bus.emit(Event(PLAN_READY, {
            "target": self.target.url,
            "plan": [s.to_dict() for s in plan],
        }))
        if not plan:
            self.log("no applicable operators for the current intensity/scope", level="warn")
            self.set_state("done")
            return []
        self.log(f"planned {len(plan)} operators: " + ", ".join(s.name for s in plan))
        for s in plan:
            self.log(f"· {s.name} — {s.rationale}")

        # ---- assessment phase: stand up attackers (children of the Architect) ----
        self.ctx.set_phase("assessment", f"{len(plan)} operators engaging {self.target.host}")
        attackers = []
        for spec in plan:
            atk = Attacker(self.ctx, self.target, spec, parent=self.id)
            attackers.append(atk)
            atk.run()  # sequential attackers, parallel leaf-workers (deadlock-free)
        self.set_state("done")
        return attackers
