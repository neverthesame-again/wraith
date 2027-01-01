"""Reporter — the Scribe. Dedupes + scores findings and writes JSON/MD/HTML."""
from __future__ import annotations

from ..core.agent import BaseAgent
from ..core.events import REPORT_READY, Event
from ..reporting.report import build_report, write_reports


class Reporter(BaseAgent):
    role = "reporter"

    def __init__(self, ctx, parent=None):
        super().__init__(ctx, "Reporter", specialization="reporting", parent=parent)

    def run(self) -> tuple:
        self.set_state("active")
        self.ctx.set_phase("reporting", "Compiling the assessment report")
        report = build_report(self.ctx)
        paths = write_reports(self.ctx, report)
        self.ctx.bus.emit(Event(REPORT_READY, {
            "paths": paths,
            "risk_score": report["risk_score"],
            "grade": report["grade"],
            "counts": report["counts"],
            "total": report["total"],
        }))
        self.log(f"report written — grade {report['grade']}, {report['total']} findings "
                 f"(score {report['risk_score']}/100)")
        self.set_state("done")
        return report, paths
