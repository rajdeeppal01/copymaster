"""Explainable deterministic pre-scoring, lifecycle state diffing, and composite final risk scoring."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any

from copymaster.core.models import DomainSnapshot
from copymaster.core.schemas import DNSRecords, NoiseClassification, RDAPInfo, TriageVerdict
from copymaster.discovery.normalize import has_mixed_script_or_idn

_FUZZER_WEIGHTS: dict[str, int] = {
    "homoglyph": 24,
    "cyrillic": 26,
    "ct-homoglyph": 28,
    "ct-combosquat": 22,
    "dictionary": 20,
    "subdomain": 20,
    "ct-tld-swap": 18,
    "ct-typosquat": 18,
    "transposition": 16,
    "omission": 16,
    "replacement": 16,
    "insertion": 15,
    "repetition": 15,
    "addition": 14,
    "hyphenation": 15,
    "vowel-swap": 14,
    "bitsquatting": 12,
}


def compute_dns_fingerprint(dns_records: DNSRecords, tls_issuer: str | None = None) -> str:
    payload = {
        "a": sorted(dns_records.a),
        "mx": sorted(dns_records.mx),
        "ns": sorted(dns_records.ns),
        "tls": tls_issuer or "",
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()[:32]


def diff_lifecycle_snapshot(
    previous: DomainSnapshot | None,
    current_dns: DNSRecords,
    current_noise: NoiseClassification,
    current_tls_issuer: str | None = None,
) -> list[dict[str, Any]]:
    """Detect security-relevant lifecycle transitions compared against the last snapshot."""
    if previous is None:
        return []

    events: list[dict[str, Any]] = []
    now_iso = datetime.now(UTC).isoformat()

    prev_a = set(previous.dns_a or [])
    curr_a = set(current_dns.a or [])
    if not prev_a and curr_a:
        events.append({"at": now_iso, "event": "newly_resolved_ip", "detail": f"A records added: {sorted(curr_a)}"})
    elif prev_a and curr_a and prev_a != curr_a:
        events.append({"at": now_iso, "event": "ip_changed", "detail": f"{sorted(prev_a)} -> {sorted(curr_a)}"})

    prev_mx = set(previous.dns_mx or [])
    curr_mx = set(current_dns.mx or [])
    if not prev_mx and curr_mx:
        events.append({"at": now_iso, "event": "mx_added", "detail": f"MX records added: {sorted(curr_mx)}"})

    if previous.noise_category == "parked" and current_noise.category == "unknown":
        events.append({"at": now_iso, "event": "parked_to_active", "detail": "Domain transitioned out of parking"})

    if not previous.tls_issuer and current_tls_issuer:
        events.append({"at": now_iso, "event": "tls_cert_issued", "detail": f"Issuer: {current_tls_issuer}"})

    return events


def compute_pre_score(
    domain: str,
    fuzzer: str,
    discovery_source: str,
    dns_records: DNSRecords,
    rdap: RDAPInfo,
    noise: NoiseClassification,
    lifecycle_events: list[dict[str, Any]] | None = None,
    tls_issuer: str | None = None,
) -> tuple[int, dict[str, int]]:
    """Compute Stage 2 deterministic pre-score (0–100) and explainable point breakdown."""
    breakdown: dict[str, int] = {}

    if noise.category in {"allowlisted", "benign_defensive"}:
        breakdown[f"suppressed_{noise.category}"] = 0
        return 0, breakdown

    if not dns_records.is_registered and discovery_source != "ct_stream":
        return 0, {"unregistered": 0}

    # Mutation / lexical score
    fuzzer_pts = _FUZZER_WEIGHTS.get(fuzzer.lower(), 14)
    breakdown[f"fuzzer:{fuzzer}"] = fuzzer_pts

    if has_mixed_script_or_idn(domain):
        breakdown["idn_homoglyph"] = 12

    if discovery_source == "ct_stream" or tls_issuer:
        breakdown["tls_certificate_observed"] = 14

    if dns_records.a or dns_records.aaaa:
        breakdown["active_web_ip"] = 12

    if dns_records.mx:
        breakdown["active_mx_email_capable"] = 12
        if any("v=spf1" in txt.lower() for txt in dns_records.txt):
            breakdown["spf_configured"] = 6

    if rdap.age_days is not None:
        if rdap.age_days <= 14:
            breakdown["newly_registered_14d"] = 22
        elif rdap.age_days <= 60:
            breakdown["recent_domain_60d"] = 12
        elif rdap.age_days <= 180:
            breakdown["young_domain_180d"] = 5

    if lifecycle_events:
        breakdown["lifecycle_activation"] = min(20, 10 * len(lifecycle_events))

    raw_score = sum(breakdown.values())

    if noise.category == "parked":
        # Keep parked domains low unless a major activation happened, but never zeroed out completely.
        penalty = -min(raw_score - 12, 35) if raw_score > 12 else 0
        if penalty:
            breakdown["parked_domain_penalty"] = penalty
        raw_score = max(5, raw_score + penalty)

    return max(0, min(100, raw_score)), breakdown


def compute_composite_score(
    pre_score: int,
    pre_breakdown: dict[str, int],
    visual_similarity: float = 0.0,
    dom_similarity: float = 0.0,
    favicon_match: bool = False,
    has_password_field: bool = False,
    has_otp_field: bool = False,
    external_form_actions: list[str] | None = None,
    vlm_verdict: TriageVerdict | None = None,
) -> tuple[int, str, dict[str, Any]]:
    """Fuse infra pre-score, visual/DOM signals, and VLM verdict into a final 0–100 risk score and status."""
    breakdown: dict[str, Any] = dict(pre_breakdown)
    score = pre_score

    if visual_similarity >= 0.85:
        breakdown["high_visual_similarity"] = 25
        score += 25
    elif visual_similarity >= 0.70:
        breakdown["moderate_visual_similarity"] = 14
        score += 14

    if dom_similarity >= 0.80:
        breakdown["high_dom_similarity"] = 16
        score += 16
    elif dom_similarity >= 0.65:
        breakdown["moderate_dom_similarity"] = 8
        score += 8

    if favicon_match:
        breakdown["favicon_hash_match"] = 15
        score += 15

    if has_password_field:
        breakdown["password_input_form"] = 18
        score += 18

    if has_otp_field:
        breakdown["otp_mfa_prompt"] = 12
        score += 12

    if external_form_actions:
        breakdown["external_form_exfil_target"] = 15
        score += 15

    # VLM multimodal verdict calibration
    status = "active"
    if vlm_verdict is not None:
        conf = vlm_verdict.confidence
        if vlm_verdict.verdict == "confirmed_phishing":
            boost = int(round(35 * conf))
            breakdown["vlm_confirmed_phishing"] = boost
            score = max(score + boost, int(round(82 + 18 * conf)))
            status = "confirmed_phishing"
        elif vlm_verdict.verdict == "likely_phishing":
            boost = int(round(25 * conf))
            breakdown["vlm_likely_phishing"] = boost
            score = max(score + boost, int(round(68 + 15 * conf)))
            status = "likely_phishing"
        elif vlm_verdict.verdict == "suspicious":
            boost = int(round(12 * conf))
            breakdown["vlm_suspicious"] = boost
            score += boost
            status = "suspicious"
        elif vlm_verdict.verdict == "parked":
            penalty = -int(round(35 * conf))
            breakdown["vlm_parked_reduction"] = penalty
            score = max(5, score + penalty)
            status = "parked"
        elif vlm_verdict.verdict == "benign":
            penalty = -int(round(30 * conf))
            breakdown["vlm_benign_reduction"] = penalty
            score = max(5, score + penalty)
            status = "active"
    else:
        if score >= 80:
            status = "likely_phishing"
        elif score >= 50:
            status = "suspicious"
        else:
            status = "active"

    final_score = max(0, min(100, int(score)))
    return final_score, status, breakdown


def score_to_severity(score: int) -> str:
    if score >= 85:
        return "critical"
    if score >= 70:
        return "high"
    return "medium"
