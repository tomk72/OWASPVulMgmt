"""Client für lokale LLMs via Ollama (z.B. Mistral).

Native Ollama-HTTP-API (/api/chat). Bleibt bewusst leichtgewichtig (httpx).
``available()`` erlaubt eine schnelle Verfügbarkeitsprüfung, damit der
Report-Service bei nicht laufendem Ollama sauber auf den Offline-Renderer
zurückfällt.
"""

from __future__ import annotations

import httpx

from app.logging_conf import get_logger

log = get_logger(__name__)


class OllamaClient:
    def __init__(self, base_url: str, model: str, timeout: int = 180):
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout = timeout

    def available(self) -> bool:
        try:
            r = httpx.get(f"{self.base_url}/api/tags", timeout=5.0)
            return r.status_code == 200
        except Exception as exc:  # noqa: BLE001
            log.info("ollama_unavailable", error=str(exc))
            return False

    def generate(self, system: str, prompt: str) -> str:
        r = httpx.post(
            f"{self.base_url}/api/chat",
            timeout=self.timeout,
            json={
                "model": self.model,
                "stream": False,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": prompt},
                ],
                # Niedrige Temperatur: faktentreu, wenig Halluzination.
                "options": {"temperature": 0.2},
            },
        )
        r.raise_for_status()
        data = r.json()
        return (data.get("message") or {}).get("content", "").strip()
