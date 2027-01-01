"""Thread-safe synchronous event bus + event vocabulary.

The engine is synchronous/threaded. Every meaningful action emits an Event.
Listeners (CLI renderer, audit log, websocket bridge) subscribe and fan out.
events.py imports nothing from the rest of WRAITH to keep the dependency graph
acyclic (models.py imports Event from here, never the reverse).
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable

# ---- event types -----------------------------------------------------------
ENGAGEMENT_START = "engagement.start"
ENGAGEMENT_PHASE = "engagement.phase"
ENGAGEMENT_DONE = "engagement.done"
ENGAGEMENT_ERROR = "engagement.error"

AGENT_SPAWNED = "agent.spawned"
AGENT_STATE = "agent.state"

SCOPE_REGISTERED = "scope.registered"
SCOPE_BLOCKED = "scope.blocked"

REQUEST = "net.request"          # a request left the engine toward an in-scope target
FINGERPRINT = "intel.fingerprint"
PLAN_READY = "plan.ready"
FINDING = "finding"
LOG = "log"
AUDIT = "audit"
TOOLS = "tools.inventory"
REPORT_READY = "report.ready"


@dataclass
class Event:
    type: str
    data: dict = field(default_factory=dict)
    ts: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {"type": self.type, "data": self.data, "ts": self.ts}


class EventBus:
    """Minimal pub/sub. Listeners are invoked in the emitting thread; a slow or
    throwing listener can never break the engine (exceptions are swallowed)."""

    def __init__(self) -> None:
        self._subs: list[Callable[[Event], Any]] = []
        self._lock = threading.Lock()

    def subscribe(self, fn: Callable[[Event], Any]) -> Callable[[Event], Any]:
        with self._lock:
            self._subs.append(fn)
        return fn

    def unsubscribe(self, fn: Callable[[Event], Any]) -> None:
        with self._lock:
            if fn in self._subs:
                self._subs.remove(fn)

    def emit(self, event: Event) -> None:
        with self._lock:
            subs = list(self._subs)
        for fn in subs:
            try:
                fn(event)
            except Exception:
                # A broken listener must never halt the assessment.
                pass

    # convenience helpers -----------------------------------------------------
    def log(self, source: str, message: str, level: str = "info", **extra: Any) -> None:
        self.emit(Event(LOG, {"source": source, "message": message, "level": level, **extra}))
