"""Nuclei-Runner: Subprozess mit JSONL-Ausgabe (Phase 1)."""

from __future__ import annotations

import json
import subprocess

from app.scanners.base import EngineRunner, RawResult, run_command


class NucleiRunner(EngineRunner):
    name = "nuclei"

    def __init__(self, binary: str = "nuclei", timeout: int = 900):
        self.binary = binary
        self.timeout = timeout

    def run(self, target_url: str, **kwargs) -> RawResult:
        cmd = [
            self.binary,
            "-u", target_url,
            "-jsonl",
            "-silent",
            "-no-color",
            "-disable-update-check",
            "-timeout", "10",
        ]
        try:
            proc = run_command(cmd, timeout=self.timeout)
        except subprocess.TimeoutExpired:
            return RawResult(self.name, ok=False, error="Timeout")
        except FileNotFoundError:
            return RawResult(
                self.name, ok=False, skipped=True,
                error="nuclei-Binary nicht gefunden",
            )

        results: list[dict] = []
        for line in (proc.stdout or "").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                results.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return RawResult(self.name, ok=True, raw=results)
