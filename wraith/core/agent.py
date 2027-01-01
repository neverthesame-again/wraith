"""Agent base classes + concurrent worker spawning.

The hierarchy the user asked for — Overseer -> Analyst -> Architect -> Attacker
-> Workers -> Reporter — is realised as:

  * BaseAgent: registers a node in the live roster, can spawn child Workers.
  * Worker: a leaf that runs one callable on the shared thread pool, captures its
    findings, and reports state (idle/active/done/error) so the UI animates.

Scope / authorization exceptions raised deep inside a worker are caught here and
turn into a clean "skipped" state rather than crashing the engagement.
"""
from __future__ import annotations

from concurrent.futures import Future, wait
from typing import Callable, Optional

from .models import AgentNode, Engagement, Finding
from .scope import AuthorizationRequired, ScopeViolation


class Worker:
    role = "worker"

    def __init__(self, ctx: Engagement, name: str, fn: Callable,
                 specialization: str = "", parent: Optional[str] = None,
                 module: str = "") -> None:
        self.ctx = ctx
        self.name = name
        self.fn = fn
        self.module = module or specialization
        self.id = ctx.next_id("wkr")
        self.node = ctx.register_agent(AgentNode(
            id=self.id, name=name, role="worker", specialization=specialization,
            parent=parent, meta={"module": self.module}))

    def __call__(self) -> list:
        self.ctx.set_agent_state(self.id, "active")
        try:
            result = self.fn(self) or []
            for f in result:
                if isinstance(f, Finding):
                    if not f.agent:
                        f.agent = self.name
                    if not f.module:
                        f.module = self.module
                    self.ctx.add_finding(f)
            self.ctx.set_agent_state(self.id, "done", findings=len(result))
            return result
        except (ScopeViolation, AuthorizationRequired) as exc:
            self.ctx.bus.log(self.name, f"skipped — {exc}", level="warn", agent=self.id)
            self.ctx.set_agent_state(self.id, "done", skipped=True)
            return []
        except Exception as exc:  # pragma: no cover - defensive
            self.ctx.bus.log(self.name, f"error — {type(exc).__name__}: {exc}", level="error", agent=self.id)
            self.ctx.set_agent_state(self.id, "error")
            return []

    def log(self, message: str, level: str = "info") -> None:
        self.ctx.bus.log(self.name, message, level=level, agent=self.id, role="worker")


class BaseAgent:
    role = "agent"

    def __init__(self, ctx: Engagement, name: str, specialization: str = "",
                 parent: Optional[str] = None) -> None:
        self.ctx = ctx
        self.name = name
        self.specialization = specialization
        self.id = ctx.next_id(self.role)
        self.node = ctx.register_agent(AgentNode(
            id=self.id, name=name, role=self.role, specialization=specialization, parent=parent))
        self.workers: list = []

    # -- logging / state -----------------------------------------------------
    def log(self, message: str, level: str = "info") -> None:
        self.ctx.bus.log(self.name, message, level=level, agent=self.id, role=self.role)

    def set_state(self, state: str, **meta) -> None:
        self.ctx.set_agent_state(self.id, state, **meta)

    # -- worker spawning -----------------------------------------------------
    def spawn(self, name: str, fn: Callable, specialization: str = "", module: str = "") -> Future:
        worker = Worker(self.ctx, name, fn, specialization=specialization,
                        parent=self.id, module=module)
        self.workers.append(worker)
        return self.ctx.pool.submit(worker)

    def run_workers(self, specs: list) -> list:
        """specs: list of dicts {name, fn, specialization?, module?}. Submits all
        to the shared pool, waits for completion, returns flattened findings."""
        futures = [self.spawn(s["name"], s["fn"], s.get("specialization", ""),
                              s.get("module", "")) for s in specs]
        done, _ = wait(futures)
        results: list = []
        for fut in futures:
            try:
                results.extend(fut.result() or [])
            except Exception:
                pass
        return results

    # -- lifecycle -----------------------------------------------------------
    def run(self):  # pragma: no cover - interface
        raise NotImplementedError
