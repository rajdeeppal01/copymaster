"""Takedown Evidence ZIP bundle generator for registrar/host abuse submissions."""

from __future__ import annotations

import io
import json
import zipfile
from datetime import UTC, datetime

from copymaster.core.models import Brand, CandidateDomain, Inspection
from copymaster.core.storage import ArtifactStorage


async def build_evidence_bundle_zip(
    brand: Brand,
    candidate: CandidateDomain,
    inspection: Inspection | None,
    storage: ArtifactStorage,
) -> bytes:
    """Package screenshots, DOM snippet, DNS/RDAP/TLS metadata, and a Markdown takedown brief into a ZIP."""
    generated_at = datetime.now(UTC).isoformat()

    metadata = {
        "generated_at_utc": generated_at,
        "target_brand": {"name": brand.name, "primary_domain": brand.primary_domain},
        "candidate": {
            "domain": candidate.domain,
            "punycode": candidate.punycode,
            "fuzzer": candidate.fuzzer,
            "discovery_source": candidate.discovery_source,
            "status": candidate.status,
            "pre_score": candidate.pre_score,
            "final_score": candidate.final_score,
            "score_breakdown": candidate.score_breakdown,
            "dns": {
                "a": candidate.dns_a,
                "aaaa": candidate.dns_aaaa,
                "mx": candidate.dns_mx,
                "ns": candidate.dns_ns,
                "txt": candidate.dns_txt,
            },
            "network": {
                "asn": candidate.ip_asn,
                "org": candidate.ip_org,
                "country": candidate.ip_country,
            },
            "registration": {
                "registrar": candidate.registrar,
                "created_at": candidate.domain_created_at.isoformat() if candidate.domain_created_at else None,
                "age_days": candidate.domain_age_days,
            },
            "lifecycle_events": candidate.lifecycle_events,
        },
        "inspection": None,
    }

    if inspection is not None:
        metadata["inspection"] = {
            "inspected_at_utc": inspection.inspected_at.isoformat() if inspection.inspected_at else None,
            "target_url": inspection.target_url,
            "final_url": inspection.final_url,
            "redirect_chain": inspection.redirect_chain,
            "http_status": inspection.http_status,
            "response_headers": inspection.response_headers,
            "page_title": inspection.page_title,
            "tls_subject": inspection.tls_subject,
            "tls_issuer": inspection.tls_issuer,
            "visual_similarity": inspection.visual_similarity,
            "dom_similarity": inspection.dom_similarity,
            "favicon_match": inspection.favicon_match,
            "has_password_field": inspection.has_password_field,
            "has_otp_field": inspection.has_otp_field,
            "external_form_actions": inspection.external_form_actions,
            "vlm_triage": {
                "provider": inspection.vlm_provider,
                "model": inspection.vlm_model,
                "verdict": inspection.vlm_verdict,
                "impersonated_brand": inspection.vlm_impersonated_brand,
                "credential_harvesting_intent": inspection.vlm_credential_intent,
                "confidence": inspection.vlm_confidence,
                "reasoning": inspection.vlm_reasoning,
                "recommended_action": inspection.vlm_recommended_action,
            },
        }

    report_lines = [
        f"# Abuse / Phishing Takedown Evidence Packet: `{candidate.domain}`",
        "",
        f"- **Generated (UTC):** {generated_at}",
        f"- **Impersonated Brand:** {brand.name} (`{brand.primary_domain}`)",
        f"- **Suspicious Domain:** `{candidate.domain}` (Punycode: `{candidate.punycode}`)",
        f"- **Risk Score / Status:** `{candidate.final_score}/100` (`{candidate.status}`)",
        f"- **Mutation / Source:** `{candidate.fuzzer}` via `{candidate.discovery_source}`",
        f"- **Registrar / Age:** {candidate.registrar or 'Unknown'} ({candidate.domain_age_days if candidate.domain_age_days is not None else 'Unknown'} days)",
        f"- **IP / ASN:** {', '.join(candidate.dns_a) or 'None'} ({candidate.ip_asn or 'Unknown'} / {candidate.ip_org or 'Unknown'})",
        f"- **MX Records:** {', '.join(candidate.dns_mx) or 'None'}",
        "",
    ]

    if inspection is not None:
        report_lines.extend(
            [
                "## Active Web Inspection Findings",
                f"- **Final URL:** `{inspection.final_url or inspection.target_url}` (HTTP {inspection.http_status})",
                f"- **Page Title:** {inspection.page_title or 'N/A'}",
                f"- **TLS Issuer:** {inspection.tls_issuer or 'N/A'}",
                f"- **Visual Similarity:** {inspection.visual_similarity:.1%} | **DOM Similarity:** {inspection.dom_similarity:.1%}",
                f"- **Password Form:** {inspection.has_password_field} | **OTP Prompt:** {inspection.has_otp_field}",
                f"- **VLM Verdict:** `{inspection.vlm_verdict or 'N/A'}` (confidence: {inspection.vlm_confidence or 0:.0%}, action: `{inspection.vlm_recommended_action or 'N/A'}`)",
                "",
                "### VLM / Analyst Evidence Notes",
            ]
        )
        for bullet in inspection.vlm_reasoning or []:
            report_lines.append(f"- {bullet}")
        report_lines.append("")

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("report.md", "\n".join(report_lines))
        zf.writestr("evidence.json", json.dumps(metadata, indent=2, default=str))

        if inspection and inspection.dom_snippet:
            zf.writestr("dom_snippet.txt", inspection.dom_snippet)

        if inspection and inspection.screenshot_key:
            shot = await storage.get_bytes(inspection.screenshot_key)
            if shot:
                zf.writestr("candidate_screenshot.png", shot)

        if brand.baseline_screenshot_key:
            base_shot = await storage.get_bytes(brand.baseline_screenshot_key)
            if base_shot:
                zf.writestr("brand_baseline.png", base_shot)

    return buf.getvalue()
