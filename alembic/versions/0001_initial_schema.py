"""Initial CopyMaster schema: brands, candidate_domains, domain_snapshots, inspections, alerts.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-18 00:00:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0001_initial_schema"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "brands",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("name", sa.String(length=120), nullable=False, unique=True),
        sa.Column("primary_domain", sa.String(length=255), nullable=False, unique=True),
        sa.Column("keywords", sa.JSON(), nullable=False),
        sa.Column("allowlist_domains", sa.JSON(), nullable=False),
        sa.Column("allowlist_mx_patterns", sa.JSON(), nullable=False),
        sa.Column("allowlist_asns", sa.JSON(), nullable=False),
        sa.Column("tlds", sa.JSON(), nullable=False),
        sa.Column("baseline_url", sa.String(length=512), nullable=True),
        sa.Column("baseline_screenshot_key", sa.String(length=512), nullable=True),
        sa.Column("baseline_phash", sa.String(length=64), nullable=True),
        sa.Column("baseline_dhash", sa.String(length=64), nullable=True),
        sa.Column("baseline_dom_simhash", sa.String(length=64), nullable=True),
        sa.Column("baseline_favicon_hash", sa.String(length=64), nullable=True),
        sa.Column("baseline_title", sa.String(length=512), nullable=True),
        sa.Column("baseline_updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_brands_primary_domain", "brands", ["primary_domain"], unique=True)

    op.create_table(
        "candidate_domains",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("brand_id", sa.Integer(), sa.ForeignKey("brands.id", ondelete="CASCADE"), nullable=False),
        sa.Column("domain", sa.String(length=255), nullable=False),
        sa.Column("punycode", sa.String(length=255), nullable=False),
        sa.Column("fuzzer", sa.String(length=64), nullable=False),
        sa.Column("discovery_source", sa.String(length=64), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("status", sa.String(length=40), nullable=False),
        sa.Column("noise_category", sa.String(length=40), nullable=True),
        sa.Column("noise_reason", sa.String(length=255), nullable=True),
        sa.Column("is_registered", sa.Boolean(), nullable=False),
        sa.Column("dns_a", sa.JSON(), nullable=False),
        sa.Column("dns_aaaa", sa.JSON(), nullable=False),
        sa.Column("dns_mx", sa.JSON(), nullable=False),
        sa.Column("dns_ns", sa.JSON(), nullable=False),
        sa.Column("dns_txt", sa.JSON(), nullable=False),
        sa.Column("ip_asn", sa.String(length=64), nullable=True),
        sa.Column("ip_org", sa.String(length=255), nullable=True),
        sa.Column("ip_country", sa.String(length=16), nullable=True),
        sa.Column("registrar", sa.String(length=255), nullable=True),
        sa.Column("domain_created_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("domain_age_days", sa.Integer(), nullable=True),
        sa.Column("pre_score", sa.Integer(), nullable=False),
        sa.Column("final_score", sa.Integer(), nullable=False),
        sa.Column("score_breakdown", sa.JSON(), nullable=False),
        sa.Column("lifecycle_events", sa.JSON(), nullable=False),
        sa.Column("has_lifecycle_change", sa.Boolean(), nullable=False),
        sa.UniqueConstraint("brand_id", "punycode", name="uq_brand_punycode"),
    )
    op.create_index("ix_candidate_domains_brand_id", "candidate_domains", ["brand_id"])
    op.create_index("ix_candidate_domains_domain", "candidate_domains", ["domain"])
    op.create_index("ix_candidate_domains_punycode", "candidate_domains", ["punycode"])
    op.create_index("ix_candidate_domains_status", "candidate_domains", ["status"])
    op.create_index("ix_candidate_domains_pre_score", "candidate_domains", ["pre_score"])
    op.create_index("ix_candidate_domains_final_score", "candidate_domains", ["final_score"])

    op.create_table(
        "domain_snapshots",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column(
            "candidate_id",
            sa.Integer(),
            sa.ForeignKey("candidate_domains.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("captured_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("dns_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("dns_a", sa.JSON(), nullable=False),
        sa.Column("dns_mx", sa.JSON(), nullable=False),
        sa.Column("dns_ns", sa.JSON(), nullable=False),
        sa.Column("tls_issuer", sa.String(length=255), nullable=True),
        sa.Column("http_status", sa.Integer(), nullable=True),
        sa.Column("noise_category", sa.String(length=40), nullable=True),
    )
    op.create_index("ix_domain_snapshots_candidate_id", "domain_snapshots", ["candidate_id"])

    op.create_table(
        "inspections",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column(
            "candidate_id",
            sa.Integer(),
            sa.ForeignKey("candidate_domains.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("inspected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("target_url", sa.String(length=512), nullable=False),
        sa.Column("final_url", sa.String(length=1024), nullable=True),
        sa.Column("redirect_chain", sa.JSON(), nullable=False),
        sa.Column("http_status", sa.Integer(), nullable=True),
        sa.Column("response_headers", sa.JSON(), nullable=False),
        sa.Column("page_title", sa.String(length=512), nullable=True),
        sa.Column("tls_subject", sa.String(length=512), nullable=True),
        sa.Column("tls_issuer", sa.String(length=512), nullable=True),
        sa.Column("screenshot_key", sa.String(length=512), nullable=True),
        sa.Column("dom_snippet", sa.Text(), nullable=True),
        sa.Column("favicon_hash", sa.String(length=64), nullable=True),
        sa.Column("phash", sa.String(length=64), nullable=True),
        sa.Column("dhash", sa.String(length=64), nullable=True),
        sa.Column("dom_simhash", sa.String(length=64), nullable=True),
        sa.Column("visual_similarity", sa.Float(), nullable=False),
        sa.Column("dom_similarity", sa.Float(), nullable=False),
        sa.Column("favicon_match", sa.Boolean(), nullable=False),
        sa.Column("has_password_field", sa.Boolean(), nullable=False),
        sa.Column("has_otp_field", sa.Boolean(), nullable=False),
        sa.Column("external_form_actions", sa.JSON(), nullable=False),
        sa.Column("vlm_provider", sa.String(length=40), nullable=True),
        sa.Column("vlm_model", sa.String(length=120), nullable=True),
        sa.Column("vlm_verdict", sa.String(length=40), nullable=True),
        sa.Column("vlm_impersonated_brand", sa.String(length=120), nullable=True),
        sa.Column("vlm_credential_intent", sa.Boolean(), nullable=True),
        sa.Column("vlm_visual_impersonation", sa.Boolean(), nullable=True),
        sa.Column("vlm_confidence", sa.Float(), nullable=True),
        sa.Column("vlm_reasoning", sa.JSON(), nullable=False),
        sa.Column("vlm_recommended_action", sa.String(length=40), nullable=True),
        sa.Column("error", sa.Text(), nullable=True),
    )
    op.create_index("ix_inspections_candidate_id", "inspections", ["candidate_id"])

    op.create_table(
        "alerts",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column(
            "candidate_id",
            sa.Integer(),
            sa.ForeignKey("candidate_domains.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "inspection_id",
            sa.Integer(),
            sa.ForeignKey("inspections.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("severity", sa.String(length=20), nullable=False),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("risk_score", sa.Integer(), nullable=False),
        sa.Column("acknowledged", sa.Boolean(), nullable=False),
        sa.Column("dispatched_channels", sa.JSON(), nullable=False),
    )
    op.create_index("ix_alerts_candidate_id", "alerts", ["candidate_id"])
    op.create_index("ix_alerts_created_at", "alerts", ["created_at"])
    op.create_index("ix_alerts_severity", "alerts", ["severity"])
    op.create_index("ix_alerts_acknowledged", "alerts", ["acknowledged"])


def downgrade() -> None:
    op.drop_table("alerts")
    op.drop_table("inspections")
    op.drop_table("domain_snapshots")
    op.drop_table("candidate_domains")
    op.drop_table("brands")
