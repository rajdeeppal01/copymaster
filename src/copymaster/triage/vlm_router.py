"""Pluggable multimodal VLM/LLM triage router supporting Gemini (default), OpenAI, Ollama, and Mock."""

from __future__ import annotations

import base64
import json
import logging
import re
from typing import Any

import httpx

from copymaster.core.config import Settings, get_settings
from copymaster.core.schemas import TriageVerdict
from copymaster.triage.prompts import SYSTEM_PROMPT, build_triage_user_prompt

logger = logging.getLogger(__name__)


def _extract_json_object(raw_text: str) -> dict[str, Any]:
    """Robustly parse JSON even if a model wraps output in markdown code fences."""
    cleaned = raw_text.strip()
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, flags=re.DOTALL)
    if fence:
        cleaned = fence.group(1)
    else:
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start != -1 and end != -1 and end > start:
            cleaned = cleaned[start : end + 1]
    return json.loads(cleaned)


class VLMTriageRouter:
    """Routes multimodal phishing triage requests to Gemini, OpenAI, Ollama, or deterministic mock."""

    def __init__(self, settings: Settings | None = None, provider_override: str | None = None) -> None:
        self.settings = settings or get_settings()
        self.provider = (provider_override or self.settings.vlm_provider).lower()

    def active_model_name(self) -> str:
        if self.provider == "gemini":
            return self.settings.gemini_model
        if self.provider == "openai":
            return self.settings.openai_model
        if self.provider == "ollama":
            return self.settings.ollama_model
        return "heuristic-mock-v1"

    async def triage(
        self,
        context: dict[str, Any],
        screenshot_bytes: bytes | None = None,
    ) -> tuple[TriageVerdict, str, str]:
        """Run triage and return `(TriageVerdict, provider_used, model_used)`."""
        if self.provider == "gemini":
            if not self.settings.gemini_api_key:
                logger.info("COPYMASTER_GEMINI_API_KEY not set; falling back to deterministic heuristic mock triage")
                return self._triage_mock(context), "mock-fallback", "heuristic-mock-v1"
            try:
                verdict = await self._triage_gemini(context, screenshot_bytes)
                return verdict, "gemini", self.settings.gemini_model
            except Exception as exc:
                logger.warning("Gemini triage error (%s); falling back to heuristic mock", exc)
                return self._triage_mock(context), "mock-fallback", "heuristic-mock-v1"

        if self.provider == "openai":
            if not self.settings.openai_api_key:
                logger.info("COPYMASTER_OPENAI_API_KEY not set; falling back to heuristic mock triage")
                return self._triage_mock(context), "mock-fallback", "heuristic-mock-v1"
            try:
                verdict = await self._triage_openai(context, screenshot_bytes)
                return verdict, "openai", self.settings.openai_model
            except Exception as exc:
                logger.warning("OpenAI triage error (%s); falling back to heuristic mock", exc)
                return self._triage_mock(context), "mock-fallback", "heuristic-mock-v1"

        if self.provider == "ollama":
            try:
                verdict = await self._triage_ollama(context, screenshot_bytes)
                return verdict, "ollama", self.settings.ollama_model
            except Exception as exc:
                logger.warning("Ollama triage error (%s); falling back to heuristic mock", exc)
                return self._triage_mock(context), "mock-fallback", "heuristic-mock-v1"

        return self._triage_mock(context), "mock", "heuristic-mock-v1"

    async def _triage_gemini(self, context: dict[str, Any], screenshot_bytes: bytes | None) -> TriageVerdict:
        from google import genai
        from google.genai import types

        client = genai.Client(api_key=self.settings.gemini_api_key)
        prompt = build_triage_user_prompt(context)
        contents: list[Any] = [prompt]
        if screenshot_bytes:
            contents.append(types.Part.from_bytes(data=screenshot_bytes, mime_type="image/png"))

        response = await client.aio.models.generate_content(
            model=self.settings.gemini_model,
            contents=contents,
            config=types.GenerateContentConfig(
                system_instruction=SYSTEM_PROMPT,
                temperature=0.1,
                response_mime_type="application/json",
                response_schema=TriageVerdict,
            ),
        )
        raw = response.text or "{}"
        return TriageVerdict.model_validate(_extract_json_object(raw))

    async def _triage_openai(self, context: dict[str, Any], screenshot_bytes: bytes | None) -> TriageVerdict:
        prompt = build_triage_user_prompt(context)
        user_content: list[dict[str, Any]] = [{"type": "text", "text": prompt}]
        if screenshot_bytes:
            b64 = base64.b64encode(screenshot_bytes).decode("ascii")
            user_content.append(
                {"type": "image_url", "image_url": {"url": f"data:image/png;base64,{b64}"}}
            )

        payload = {
            "model": self.settings.openai_model,
            "temperature": 0.1,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": user_content},
            ],
        }
        async with httpx.AsyncClient(timeout=45.0) as client:
            resp = await client.post(
                "https://api.openai.com/v1/chat/completions",
                headers={
                    "Authorization": f"Bearer {self.settings.openai_api_key}",
                    "Content-Type": "application/json",
                },
                json=payload,
            )
            resp.raise_for_status()
            raw = resp.json()["choices"][0]["message"]["content"]
        return TriageVerdict.model_validate(_extract_json_object(raw))

    async def _triage_ollama(self, context: dict[str, Any], screenshot_bytes: bytes | None) -> TriageVerdict:
        prompt = build_triage_user_prompt(context)
        message: dict[str, Any] = {"role": "user", "content": prompt}
        if screenshot_bytes:
            message["images"] = [base64.b64encode(screenshot_bytes).decode("ascii")]

        payload = {
            "model": self.settings.ollama_model,
            "stream": False,
            "format": "json",
            "options": {"temperature": 0.1},
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                message,
            ],
        }
        base = self.settings.ollama_base_url.rstrip("/")
        async with httpx.AsyncClient(timeout=90.0) as client:
            resp = await client.post(f"{base}/api/chat", json=payload)
            resp.raise_for_status()
            raw = resp.json()["message"]["content"]
        return TriageVerdict.model_validate(_extract_json_object(raw))

    def _triage_mock(self, context: dict[str, Any]) -> TriageVerdict:
        """Deterministic offline triage model for local development and automated test verification."""
        brand_name = str(context.get("target_brand") or "Unknown Brand")
        page_title = str(context.get("page_title") or "").lower()
        snippet = str(context.get("dom_snippet") or "").lower()
        has_pw = bool(context.get("has_password_field"))
        has_otp = bool(context.get("has_otp_field"))
        visual_sim = float(context.get("visual_similarity") or 0.0)
        dom_sim = float(context.get("dom_similarity") or 0.0)
        favicon_match = bool(context.get("favicon_match"))
        age_days = context.get("domain_age_days")

        brand_mentioned = brand_name.lower() in page_title or brand_name.lower() in snippet
        parking_hit = any(
            m in snippet for m in ("domain is for sale", "buy this domain", "sedoparking", "parkingcrew")
        )

        reasons: list[str] = []
        if parking_hit:
            reasons.append("Page text matches domain-for-sale / parking template.")
            return TriageVerdict(
                verdict="parked",
                impersonated_brand=None,
                credential_harvesting_intent=False,
                visual_impersonation_detected=False,
                confidence=0.88,
                reasoning=reasons,
                recommended_action="monitor",
            )

        if has_pw:
            reasons.append("Detected active password credential input field on look-alike domain.")
        if has_otp:
            reasons.append("Detected OTP/MFA verification prompt.")
        if visual_sim >= 0.75:
            reasons.append(f"High perceptual visual similarity ({visual_sim:.0%}) to {brand_name} baseline.")
        if dom_sim >= 0.70:
            reasons.append(f"High DOM structural similarity ({dom_sim:.0%}) to {brand_name} baseline.")
        if favicon_match:
            reasons.append("Exact favicon hash match against legitimate brand site.")
        if brand_mentioned:
            reasons.append(f"Page title/content explicitly references '{brand_name}'.")
        if age_days is not None and age_days <= 30:
            reasons.append(f"Newly registered domain ({age_days} days old).")

        if (has_pw or has_otp) and (brand_mentioned or visual_sim >= 0.75 or favicon_match):
            return TriageVerdict(
                verdict="confirmed_phishing",
                impersonated_brand=brand_name,
                credential_harvesting_intent=True,
                visual_impersonation_detected=visual_sim >= 0.70 or brand_mentioned,
                confidence=0.93,
                reasoning=reasons or ["Active credential form impersonating target brand."],
                recommended_action="initiate_takedown",
            )

        if has_pw or visual_sim >= 0.80 or (brand_mentioned and dom_sim >= 0.65):
            return TriageVerdict(
                verdict="likely_phishing",
                impersonated_brand=brand_name if brand_mentioned or visual_sim >= 0.75 else None,
                credential_harvesting_intent=has_pw,
                visual_impersonation_detected=visual_sim >= 0.75,
                confidence=0.78,
                reasoning=reasons or ["Suspicious brand look-alike with elevated visual/form signals."],
                recommended_action="block_ioc",
            )

        if brand_mentioned or visual_sim >= 0.60:
            return TriageVerdict(
                verdict="suspicious",
                impersonated_brand=brand_name if brand_mentioned else None,
                credential_harvesting_intent=False,
                visual_impersonation_detected=visual_sim >= 0.60,
                confidence=0.62,
                reasoning=reasons or ["Look-alike domain references target brand without login form."],
                recommended_action="monitor",
            )

        return TriageVerdict(
            verdict="benign",
            impersonated_brand=None,
            credential_harvesting_intent=False,
            visual_impersonation_detected=False,
            confidence=0.72,
            reasoning=["No credential harvesting forms or strong visual brand impersonation observed."],
            recommended_action="ignore",
        )
