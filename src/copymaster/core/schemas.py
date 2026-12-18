"""Pydantic v2 schemas for API requests, responses, pipeline DTOs, and VLM structured verdicts."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class BrandCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    primary_domain: str = Field(..., min_length=3, max_length=255)
    keywords: list[str] = Field(default_factory=list)
    allowlist_domains: list[str] = Field(default_factory=list)
    allowlist_mx_patterns: list[str] = Field(default_factory=list)
    allowlist_asns: list[str] = Field(default_factory=list)
    tlds: list[str] = Field(default_factory=lambda: ["com", "net", "org", "co", "io", "xyz"])


class BrandRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    primary_domain: str
    keywords: list[str]
    allowlist_domains: list[str]
    allowlist_mx_patterns: list[str]
    allowlist_asns: list[str]
    tlds: list[str]
    baseline_url: str | None = None
    baseline_screenshot_key: str | None = None
    baseline_title: str | None = None
    baseline_updated_at: datetime | None = None
    created_at: datetime


class DiscoveredCandidate(BaseModel):
    """Normalized output of any discovery source (dnstwist, CT stream, NRD)."""

    domain: str
    punycode: str
    fuzzer: str
    discovery_source: str
    brand_id: int | None = None
    tls_issuer: str | None = None


class DNSRecords(BaseModel):
    is_registered: bool = False
    is_wildcard: bool = False
    a: list[str] = Field(default_factory=list)
    aaaa: list[str] = Field(default_factory=list)
    mx: list[str] = Field(default_factory=list)
    ns: list[str] = Field(default_factory=list)
    txt: list[str] = Field(default_factory=list)
    cname: list[str] = Field(default_factory=list)


class RDAPInfo(BaseModel):
    registrar: str | None = None
    created_at: datetime | None = None
    age_days: int | None = None
    source: str = "rdap"


class ASNInfo(BaseModel):
    asn: str | None = None
    org: str | None = None
    country: str | None = None


class NoiseClassification(BaseModel):
    category: Literal["allowlisted", "benign_defensive", "parked", "unknown"] = "unknown"
    reason: str | None = None


class TriageVerdict(BaseModel):
    """Strict structured JSON schema returned by any VLM triage provider."""

    verdict: Literal["benign", "parked", "suspicious", "likely_phishing", "confirmed_phishing"]
    impersonated_brand: str | None = None
    credential_harvesting_intent: bool = False
    visual_impersonation_detected: bool = False
    confidence: float = Field(ge=0.0, le=1.0)
    reasoning: list[str] = Field(default_factory=list)
    recommended_action: Literal["ignore", "monitor", "block_ioc", "initiate_takedown"] = "monitor"


class InspectionRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    candidate_id: int
    inspected_at: datetime
    target_url: str
    final_url: str | None = None
    redirect_chain: list[str] = Field(default_factory=list)
    http_status: int | None = None
    page_title: str | None = None
    tls_issuer: str | None = None
    screenshot_key: str | None = None
    visual_similarity: float = 0.0
    dom_similarity: float = 0.0
    favicon_match: bool = False
    has_password_field: bool = False
    has_otp_field: bool = False
    external_form_actions: list[str] = Field(default_factory=list)
    vlm_provider: str | None = None
    vlm_model: str | None = None
    vlm_verdict: str | None = None
    vlm_impersonated_brand: str | None = None
    vlm_credential_intent: bool | None = None
    vlm_visual_impersonation: bool | None = None
    vlm_confidence: float | None = None
    vlm_reasoning: list[str] = Field(default_factory=list)
    vlm_recommended_action: str | None = None
    error: str | None = None


class CandidateRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    brand_id: int
    domain: str
    punycode: str
    fuzzer: str
    discovery_source: str
    first_seen_at: datetime
    last_seen_at: datetime
    status: str
    noise_category: str | None = None
    noise_reason: str | None = None
    is_registered: bool
    dns_a: list[str]
    dns_mx: list[str]
    dns_ns: list[str]
    ip_asn: str | None = None
    ip_org: str | None = None
    ip_country: str | None = None
    registrar: str | None = None
    domain_age_days: int | None = None
    pre_score: int
    final_score: int
    score_breakdown: dict[str, Any] = Field(default_factory=dict)
    has_lifecycle_change: bool = False


class AlertRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    candidate_id: int
    inspection_id: int | None = None
    created_at: datetime
    severity: str
    title: str
    summary: str
    risk_score: int
    acknowledged: bool
    dispatched_channels: list[str] = Field(default_factory=list)


class ScanRequest(BaseModel):
    max_candidates: int | None = Field(default=None, ge=1, le=5000)
    include_dictionary: bool = False
    run_inspection: bool = True
    run_vlm: bool = True
    vlm_provider: Literal["gemini", "openai", "ollama", "mock"] | None = None


class VerdictOverrideRequest(BaseModel):
    status: Literal[
        "allowlisted",
        "benign_defensive",
        "parked",
        "suspicious",
        "likely_phishing",
        "confirmed_phishing",
        "dismissed",
    ]
    note: str | None = None
