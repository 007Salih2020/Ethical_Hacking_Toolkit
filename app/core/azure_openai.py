from __future__ import annotations

import asyncio
import json
from typing import Any

from openai import AsyncAzureOpenAI
from tenacity import retry, retry_if_exception_type, stop_after_attempt, wait_exponential

from app.core.config import Settings, get_settings
from app.core.logging import audit_event, get_logger


class AzureOpenAIClient:
    """Thin Azure OpenAI wrapper with deterministic mock fallbacks."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        self.logger = get_logger(self.__class__.__name__)
        self._client: AsyncAzureOpenAI | None = None
        if self.settings.azure_openai_configured:
            self._client = AsyncAzureOpenAI(
                api_key=self.settings.azure_openai_api_key.get_secret_value() if self.settings.azure_openai_api_key else "",
                azure_endpoint=self.settings.azure_openai_endpoint,
                api_version=self.settings.azure_openai_api_version,
                timeout=self.settings.request_timeout_seconds,
            )

    @property
    def enabled(self) -> bool:
        return self._client is not None and not self.settings.demo_mode

    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, min=1, max=8),
        retry=retry_if_exception_type(Exception),
        reraise=True,
    )
    async def _chat_json(self, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        if not self._client:
            raise RuntimeError("Azure OpenAI client is not configured.")

        audit_event(
            self.logger,
            "azure_openai_request",
            deployment=self.settings.azure_openai_deployment_name,
            prompt_type="json",
        )
        response = await asyncio.wait_for(
            self._client.chat.completions.create(
                model=self.settings.azure_openai_deployment_name,
                response_format={"type": "json_object"},
                temperature=0.2,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            ),
            timeout=self.settings.request_timeout_seconds,
        )
        content = response.choices[0].message.content or "{}"
        return self._safe_json_loads(content)

    @staticmethod
    def _safe_json_loads(content: str) -> dict[str, Any]:
        try:
            payload = json.loads(content)
            if isinstance(payload, dict):
                return payload
        except json.JSONDecodeError:
            pass
        return {"raw_content": content}

    def _mock_response(self, task_name: str, default: dict[str, Any]) -> dict[str, Any]:
        audit_event(self.logger, "azure_openai_mock_response", task=task_name)
        return {"task": task_name, "ai_generated": True, **default}

    async def complete_json(
        self,
        *,
        task_name: str,
        system_prompt: str,
        user_prompt: str,
        default: dict[str, Any],
    ) -> dict[str, Any]:
        if not self.enabled:
            return self._mock_response(task_name, default)

        try:
            result = await self._chat_json(system_prompt, user_prompt)
            result["ai_generated"] = True
            return result
        except Exception as exc:  # pragma: no cover - exercised only on live API failure
            audit_event(self.logger, "azure_openai_fallback", task=task_name, error=str(exc))
            return self._mock_response(task_name, default)

    async def suggest_recon_modules(
        self,
        *,
        target: str,
        objective: str,
        available_modules: list[str],
    ) -> list[str]:
        default_modules = self._heuristic_recon_modules(target, available_modules)
        result = await self.complete_json(
            task_name="recon_module_selection",
            system_prompt=(
                "You are a defensive security planner. Select the safest and most relevant recon "
                "modules for an authorized internal assessment. Return JSON with keys modules and rationale."
            ),
            user_prompt=json.dumps(
                {
                    "target": target,
                    "objective": objective,
                    "available_modules": available_modules,
                }
            ),
            default={"modules": default_modules, "rationale": "Deterministic heuristic module selection."},
        )
        modules = result.get("modules", default_modules)
        return [module for module in modules if module in available_modules] or default_modules

    async def generate_risk_narrative(self, findings: list[dict[str, Any]]) -> dict[str, Any]:
        severity_order = ["critical", "high", "medium", "low", "info"]
        highest = next(
            (level for level in severity_order if any(item.get("severity") == level for item in findings)),
            "medium",
        )
        default = {
            "executive_summary": (
                f"The assessed environment presents a {highest} risk posture driven by "
                "externally reachable services, web application weaknesses, and control coverage gaps."
            ),
            "business_impact": (
                "An attacker could pivot from exposed services into credential theft, service disruption, "
                "or unauthorized access to regulated workloads if segmentation and monitoring are weak."
            ),
            "attack_path": [
                "Enumerate exposed services",
                "Exploit weak TLS or outdated public-facing software",
                "Use remote administration exposure for persistence or lateral movement",
            ],
            "priorities": [
                "Restrict remote administration",
                "Patch outdated internet-facing software",
                "Strengthen logging and monitoring coverage",
            ],
        }
        return await self.complete_json(
            task_name="risk_narrative",
            system_prompt=(
                "You are a CISO-facing security analyst. Produce concise, defensible JSON for "
                "executive summary, business impact, attack path, and priorities."
            ),
            user_prompt=json.dumps({"findings": findings}),
            default=default,
        )

    async def generate_remediation(self, finding: dict[str, Any]) -> dict[str, Any]:
        default = {
            "technical_remediation": (
                "Restrict exposure, patch the affected service, validate configuration hardening, "
                "and confirm corrective action with rescanning."
            ),
            "compliance_remediation": (
                "Document the gap, assign accountable ownership, update the control evidence set, "
                "and record the validation date in the risk register."
            ),
            "validation_steps": [
                "Re-run the relevant scanner in the same scope",
                "Confirm the service banner or configuration change",
                "Verify monitoring detects the corrected state",
            ],
            "operational_priority": "High within the next change window.",
        }
        return await self.complete_json(
            task_name="remediation_generation",
            system_prompt=(
                "You are a remediation engineer. Return JSON with technical_remediation, "
                "compliance_remediation, validation_steps, and operational_priority."
            ),
            user_prompt=json.dumps({"finding": finding}),
            default=default,
        )

    async def generate_executive_summary(self, run_summary: dict[str, Any]) -> dict[str, Any]:
        default = {
            "executive_summary": (
                "AegisAI completed a defensive assessment using discovery, assessment, threat interpretation, "
                "and control mapping. The current run identified material exposure that should be remediated "
                "before broader production rollout."
            ),
            "top_messages": [
                "Remote administration exposure requires tighter access control.",
                "Web hardening and patch discipline need improvement.",
                "Logging coverage and evidence retention should be strengthened.",
            ],
        }
        return await self.complete_json(
            task_name="executive_summary",
            system_prompt=(
                "You write concise board-ready security updates. Return JSON with executive_summary "
                "and top_messages."
            ),
            user_prompt=json.dumps(run_summary),
            default=default,
        )

    @staticmethod
    def _heuristic_recon_modules(target: str, available_modules: list[str]) -> list[str]:
        target_lower = target.lower()
        if any(char.isalpha() for char in target_lower):
            preferred = ["harvester", "amass", "nmap", "shodan", "censys"]
        else:
            preferred = ["nmap", "shodan", "censys"]
        return [module for module in preferred if module in available_modules]
