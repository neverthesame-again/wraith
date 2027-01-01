"""Append-only audit log.

Every scope registration, outbound request, tool invocation and finding is
written as one JSON object per line to ``<output>/audit-<engagement>.jsonl`` and
mirrored onto the event bus. This is both an accountability record (what did the
framework touch, when, at whose authorization) and the raw material a later run
can replay.
"""
from __future__ import annotations

import json
import os
import threading
import time

from .events import AUDIT, Event, EventBus


class AuditLog:
    def __init__(self, path: str, bus: EventBus | None = None) -> None:
        self.path = path
        self.bus = bus
        self._lock = threading.Lock()
        parent = os.path.dirname(os.path.abspath(path))
        if parent:
            os.makedirs(parent, exist_ok=True)

    def record(self, action: str, **data) -> dict:
        entry = {"ts": time.time(), "action": action}
        entry.update(data)
        line = json.dumps(entry, default=str, ensure_ascii=False)
        with self._lock:
            try:
                with open(self.path, "a", encoding="utf-8") as fh:
                    fh.write(line + "\n")
            except OSError:
                pass
        if self.bus is not None:
            self.bus.emit(Event(AUDIT, entry))
        return entry
