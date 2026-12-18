"""PhishLLM-inspired multimodal prompts for structured phishing intent and brand-impersonation triage."""

from __future__ import annotations

import json
from typing import Any

SYSTEM_PROMPT = """You are a senior phishing threat-hunting analyst in a Security Operations Center (SOC).
Your task is to analyze a suspicious look-alike website (screenshot + DOM summary + infrastructure metadata)
and determine whether it is impersonating a legitimate target brand to harvest credentials or deceive users.

Evaluate carefully:
1. Visual brand impersonation: Does the page display the target brand's logo, color scheme, login layout, or identity while hosted on an unofficial look-alike domain?
2. Credential-harvesting intent: Does it prompt for passwords, passcodes, OTP/MFA codes, payment cards, or seed phrases?
3. Benign vs. parked vs. malicious: Distinguish legitimate unrelated businesses, parked "domain for sale" pages, and benign error pages from actual credential-harvesting or brand-impersonation sites.
4. Infrastructure corroboration: Consider domain age, IDN/homoglyph tricks, active MX records, and off-domain form submissions.

Respond ONLY with a valid JSON object strictly matching this schema:
{
  "verdict": "benign" | "parked" | "suspicious" | "likely_phishing" | "confirmed_phishing",
  "impersonated_brand": string or null,
  "credential_harvesting_intent": boolean,
  "visual_impersonation_detected": boolean,
  "confidence": number between 0.0 and 1.0,
  "reasoning": ["concise evidence bullet 1", "concise evidence bullet 2"],
  "recommended_action": "ignore" | "monitor" | "block_ioc" | "initiate_takedown"
}"""


def build_triage_user_prompt(context: dict[str, Any]) -> str:
    """Format infrastructure, DOM, and similarity evidence into a structured analyst brief."""
    return (
        "Analyze the attached viewport screenshot (if provided) together with the telemetry below "
        "and return ONLY the JSON verdict object.\n\n"
        f"TELEMETRY:\n{json.dumps(context, indent=2, default=str)}"
    )
