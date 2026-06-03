"""Engine-Runner-Basis (Phase 1).

Jede Engine wird als Subprozess bzw. API-Client eingebunden – NICHT selbst
implementiert. Runner liefern Rohdaten; die Normalisierung erfolgt getrennt
(Phase 2). Robustheit: Timeouts und definierte Fehlerbehandlung.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass, field

from app.logging_conf import get_logger

log = get_logger(__name__)


@dataclass
class RawResult:
    engine: str
    ok: bool
    raw: list[dict] = field(default_factory=list)
    error: str | None = None
    skipped: bool = False


def run_command(
    cmd: list[str], timeout: int, input_text: str | None = None
) -> subprocess.CompletedProcess:
    """Führt ein externes Tool mit hartem Timeout aus."""
    log.info("engine_exec", cmd=cmd[0], argv=cmd[1:6], timeout=timeout)
    return subprocess.run(
        cmd,
        input=input_text,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


class EngineRunner:
    name = "base"

    def run(self, target_url: str, **kwargs) -> RawResult:  # pragma: no cover
        raise NotImplementedError
