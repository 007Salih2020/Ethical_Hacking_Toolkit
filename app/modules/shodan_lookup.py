from __future__ import annotations

import httpx

from app.core.models import ExecutionMode, ModuleRunResult
from app.modules.common import SafeToolRunner


class ShodanLookupModule(SafeToolRunner):
    def __init__(self) -> None:
        super().__init__("shodan")

    async def run(self, target: str) -> ModuleRunResult:
        command = ["shodan", "host", target]
        if self.settings.demo_mode or not self.settings.shodan_configured:
            payload = self.load_mock("shodan.json")
            return self.build_result(
                mode=ExecutionMode.SIMULATED,
                command=command,
                payload=payload,
                metadata={"target": target, "reason": "demo_mode_or_api_unavailable"},
            )

        url = f"https://api.shodan.io/shodan/host/{target}"
        params = {"key": self.settings.shodan_api_key.get_secret_value()}
        try:
            async with httpx.AsyncClient(timeout=self.settings.request_timeout_seconds) as client:
                response = await client.get(url, params=params)
                response.raise_for_status()
                data = response.json()
        except Exception as exc:  # pragma: no cover - live API failure only
            payload = self.load_mock("shodan.json")
            return self.build_result(
                mode=ExecutionMode.SIMULATED,
                command=command,
                payload=payload,
                success=False,
                stderr_excerpt=str(exc),
                metadata={"target": target, "fallback": "mock"},
            )

        payload = {"matches": [data]}
        return self.build_result(
            mode=ExecutionMode.REAL,
            command=command,
            payload=payload,
            metadata={"target": target, "source": "shodan_api"},
        )
