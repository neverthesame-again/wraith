"""Attacker — a generic operator parameterised by an AttackerSpec. It spawns one
worker per native check module and one per external tool (its delegated
sub-workers), all running on the shared pool and scope-gated per request.
"""
from __future__ import annotations

from ..core.agent import BaseAgent
from ..core.models import AttackerSpec, Target
from ..knowledge import checks
from ..tools import external


class Attacker(BaseAgent):
    role = "attacker"

    def __init__(self, ctx, target: Target, spec: AttackerSpec, parent=None):
        super().__init__(ctx, spec.name, specialization=spec.specialization, parent=parent)
        self.target = target
        self.spec = spec
        self.node.meta.update({"spec": spec.key, "priority": spec.priority})

    def run(self) -> None:
        self.set_state("active", spec=self.spec.key)
        self.log(f"engaging — {self.spec.rationale}")
        specs: list = []

        for module in self.spec.modules:
            meta = checks.MODULES.get(module)
            if not meta:
                continue
            if self.ctx.intensity < meta["min"]:
                self.log(f"skip {module}: requires {meta['min'].name} intensity", level="warn")
                continue
            specs.append({
                "name": f"{self.spec.name} · {meta['name']}",
                "fn": self._module_fn(meta),
                "specialization": meta["category"],
                "module": module,
            })

        for tool in self.spec.tools:
            adapter = external.ADAPTERS.get(tool)
            if not adapter or not self.ctx.runner.is_available(tool):
                continue
            specs.append({
                "name": f"{self.spec.name} · {tool}",
                "fn": self._tool_fn(adapter),
                "specialization": tool,
                "module": tool,
            })

        if specs:
            self.run_workers(specs)
        else:
            self.log("no runnable modules/tools at this intensity", level="warn")
        self.set_state("done")

    def _module_fn(self, meta):
        def fn(worker):
            return meta["fn"](self.ctx, self.target) or []
        return fn

    def _tool_fn(self, adapter):
        def fn(worker):
            return adapter(self.ctx.runner, self.target,
                           config=self.ctx.config, intel=self.ctx.intel) or []
        return fn
