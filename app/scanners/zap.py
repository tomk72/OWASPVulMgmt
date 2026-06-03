"""ZAP-Runner: Spider + Active Scan via zaproxy-Client (Phase 1).

Robustheit: Polling mit Timeout; bei nicht erreichbarem Daemon wird der Scan
als 'skipped' markiert statt den Gesamtlauf zu sprengen.
"""

from __future__ import annotations

import time

from app.logging_conf import get_logger
from app.scanners.base import EngineRunner, RawResult

log = get_logger(__name__)


class ZapRunner(EngineRunner):
    name = "zap"

    def __init__(
        self,
        base_url: str,
        api_key: str = "",
        timeout: int = 1200,
        active_scan: bool = True,
    ):
        self.base_url = base_url
        self.api_key = api_key
        self.timeout = timeout
        self.active_scan = active_scan

    def _client(self):
        from zapv2 import ZAPv2  # lazy: nur im Worker-Container verfügbar

        proxies = {"http": self.base_url, "https": self.base_url}
        return ZAPv2(apikey=self.api_key or None, proxies=proxies)

    def run(self, target_url: str, **kwargs) -> RawResult:
        try:
            zap = self._client()
        except Exception as exc:  # noqa: BLE001
            return RawResult(self.name, ok=False, skipped=True, error=str(exc))

        deadline = time.time() + self.timeout
        try:
            zap.urlopen(target_url)
            scan_id = zap.spider.scan(target_url)
            while int(zap.spider.status(scan_id)) < 100:
                if time.time() > deadline:
                    return RawResult(self.name, ok=False, error="Spider-Timeout")
                time.sleep(2)

            if self.active_scan:
                ascan_id = zap.ascan.scan(target_url)
                while int(zap.ascan.status(ascan_id)) < 100:
                    if time.time() > deadline:
                        log.warning("zap_active_timeout", target=target_url)
                        break
                    time.sleep(5)

            alerts = zap.core.alerts(baseurl=target_url)
            return RawResult(self.name, ok=True, raw=list(alerts))
        except Exception as exc:  # noqa: BLE001
            return RawResult(self.name, ok=False, error=str(exc))
