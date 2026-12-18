"""SQLAlchemy 2.0 ORM models for brands, domains, lifecycle snapshots, inspections, and alerts."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from copymaster.core.database import Base


def utcnow() -> datetime:
    return datetime.now(UTC)


class Brand(Base):
    """Watched target brand with allowlists and legitimate visual/DOM baseline."""

    __tablename__ = "brands"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(120), unique=True, nullable=False)
    primary_domain: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    keywords: Mapped[list[str]] = mapped_column(JSON, default=list)
    allowlist_domains: Mapped[list[str]] = mapped_column(JSON, default=list)
    allowlist_mx_patterns: Mapped[list[str]] = mapped_column(JSON, default=list)
    allowlist_asns: Mapped[list[str]] = mapped_column(JSON, default=list)
    tlds: Mapped[list[str]] = mapped_column(JSON, default=list)

    # Legitimate visual & DOM baseline
    baseline_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    baseline_screenshot_key: Mapped[str | None] = mapped_column(String(512), nullable=True)
    baseline_phash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    baseline_dhash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    baseline_dom_simhash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    baseline_favicon_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    baseline_title: Mapped[str | None] = mapped_column(String(512), nullable=True)
    baseline_updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    candidates: Mapped[list[CandidateDomain]] = relationship(
        back_populates="brand", cascade="all, delete-orphan"
    )


class CandidateDomain(Base):
    """Discovered look-alike domain candidate enriched with infra, lifecycle, and risk state."""

    __tablename__ = "candidate_domains"
    __table_args__ = (UniqueConstraint("brand_id", "punycode", name="uq_brand_punycode"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    brand_id: Mapped[int] = mapped_column(ForeignKey("brands.id", ondelete="CASCADE"), index=True)

    domain: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    punycode: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    fuzzer: Mapped[str] = mapped_column(String(64), default="unknown")
    discovery_source: Mapped[str] = mapped_column(String(64), default="dnstwist")

    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    status: Mapped[str] = mapped_column(String(40), default="new", index=True)
    noise_category: Mapped[str | None] = mapped_column(String(40), nullable=True)
    noise_reason: Mapped[str | None] = mapped_column(String(255), nullable=True)

    # DNS & Infrastructure
    is_registered: Mapped[bool] = mapped_column(Boolean, default=False)
    dns_a: Mapped[list[str]] = mapped_column(JSON, default=list)
    dns_aaaa: Mapped[list[str]] = mapped_column(JSON, default=list)
    dns_mx: Mapped[list[str]] = mapped_column(JSON, default=list)
    dns_ns: Mapped[list[str]] = mapped_column(JSON, default=list)
    dns_txt: Mapped[list[str]] = mapped_column(JSON, default=list)
    ip_asn: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ip_org: Mapped[str | None] = mapped_column(String(255), nullable=True)
    ip_country: Mapped[str | None] = mapped_column(String(16), nullable=True)

    # Registration / RDAP
    registrar: Mapped[str | None] = mapped_column(String(255), nullable=True)
    domain_created_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    domain_age_days: Mapped[int | None] = mapped_column(Integer, nullable=True)

    # Risk scoring & lifecycle
    pre_score: Mapped[int] = mapped_column(Integer, default=0, index=True)
    final_score: Mapped[int] = mapped_column(Integer, default=0, index=True)
    score_breakdown: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    lifecycle_events: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    has_lifecycle_change: Mapped[bool] = mapped_column(Boolean, default=False)

    brand: Mapped[Brand] = relationship(back_populates="candidates")
    snapshots: Mapped[list[DomainSnapshot]] = relationship(
        back_populates="candidate", cascade="all, delete-orphan", order_by="DomainSnapshot.captured_at.desc()"
    )
    inspections: Mapped[list[Inspection]] = relationship(
        back_populates="candidate", cascade="all, delete-orphan", order_by="Inspection.inspected_at.desc()"
    )
    alerts: Mapped[list[Alert]] = relationship(
        back_populates="candidate", cascade="all, delete-orphan", order_by="Alert.created_at.desc()"
    )


class DomainSnapshot(Base):
    """Point-in-time DNS & TLS fingerprint for tracking domain activation transitions."""

    __tablename__ = "domain_snapshots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    candidate_id: Mapped[int] = mapped_column(
        ForeignKey("candidate_domains.id", ondelete="CASCADE"), index=True
    )
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    dns_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    dns_a: Mapped[list[str]] = mapped_column(JSON, default=list)
    dns_mx: Mapped[list[str]] = mapped_column(JSON, default=list)
    dns_ns: Mapped[list[str]] = mapped_column(JSON, default=list)
    tls_issuer: Mapped[str | None] = mapped_column(String(255), nullable=True)
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    noise_category: Mapped[str | None] = mapped_column(String(40), nullable=True)

    candidate: Mapped[CandidateDomain] = relationship(back_populates="snapshots")


class Inspection(Base):
    """Sandboxed Playwright inspection + visual/DOM similarity + VLM triage verdict."""

    __tablename__ = "inspections"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    candidate_id: Mapped[int] = mapped_column(
        ForeignKey("candidate_domains.id", ondelete="CASCADE"), index=True
    )
    inspected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    # HTTP / TLS / Render capture
    target_url: Mapped[str] = mapped_column(String(512), nullable=False)
    final_url: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    redirect_chain: Mapped[list[str]] = mapped_column(JSON, default=list)
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    response_headers: Mapped[dict[str, str]] = mapped_column(JSON, default=dict)
    page_title: Mapped[str | None] = mapped_column(String(512), nullable=True)
    tls_subject: Mapped[str | None] = mapped_column(String(512), nullable=True)
    tls_issuer: Mapped[str | None] = mapped_column(String(512), nullable=True)
    screenshot_key: Mapped[str | None] = mapped_column(String(512), nullable=True)
    dom_snippet: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Local similarity & form heuristics
    favicon_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    phash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    dhash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    dom_simhash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    visual_similarity: Mapped[float] = mapped_column(Float, default=0.0)
    dom_similarity: Mapped[float] = mapped_column(Float, default=0.0)
    favicon_match: Mapped[bool] = mapped_column(Boolean, default=False)
    has_password_field: Mapped[bool] = mapped_column(Boolean, default=False)
    has_otp_field: Mapped[bool] = mapped_column(Boolean, default=False)
    external_form_actions: Mapped[list[str]] = mapped_column(JSON, default=list)

    # Multimodal VLM Triage
    vlm_provider: Mapped[str | None] = mapped_column(String(40), nullable=True)
    vlm_model: Mapped[str | None] = mapped_column(String(120), nullable=True)
    vlm_verdict: Mapped[str | None] = mapped_column(String(40), nullable=True)
    vlm_impersonated_brand: Mapped[str | None] = mapped_column(String(120), nullable=True)
    vlm_credential_intent: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    vlm_visual_impersonation: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    vlm_confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    vlm_reasoning: Mapped[list[str]] = mapped_column(JSON, default=list)
    vlm_recommended_action: Mapped[str | None] = mapped_column(String(40), nullable=True)

    error: Mapped[str | None] = mapped_column(Text, nullable=True)

    candidate: Mapped[CandidateDomain] = relationship(back_populates="inspections")


class Alert(Base):
    """Actionable security alert created when a domain exceeds risk threshold."""

    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    candidate_id: Mapped[int] = mapped_column(
        ForeignKey("candidate_domains.id", ondelete="CASCADE"), index=True
    )
    inspection_id: Mapped[int | None] = mapped_column(
        ForeignKey("inspections.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    severity: Mapped[str] = mapped_column(String(20), default="medium", index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    risk_score: Mapped[int] = mapped_column(Integer, default=0)
    acknowledged: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    dispatched_channels: Mapped[list[str]] = mapped_column(JSON, default=list)

    candidate: Mapped[CandidateDomain] = relationship(back_populates="alerts")
