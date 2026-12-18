"""End-to-end 4-stage threat-hunting pipeline orchestrator."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from copymaster.alerting.webhooks import dispatch_alert
from copymaster.core.config import Settings, get_settings
from copymaster.core.models import Alert, Brand, CandidateDomain, DomainSnapshot, Inspection
from copymaster.core.schemas import (
    ASNInfo,
    DiscoveredCandidate,
    DNSRecords,
    RDAPInfo,
)
from copymaster.core.storage import ArtifactStorage, get_storage
from copymaster.discovery.dnstwist_wrapper import generate_dnstwist_candidates
from copymaster.enrichment.asn_geo import AsyncASNLookup
from copymaster.enrichment.dns_resolver import AsyncDNSResolver
from copymaster.enrichment.noise_filter import NoiseFilter
from copymaster.enrichment.rdap_client import AsyncRDAPClient
from copymaster.inspection.browser import BrowserInspector
from copymaster.inspection.similarity import compute_simhash_similarity, compute_visual_similarity
from copymaster.triage.scoring import (
    compute_composite_score,
    compute_dns_fingerprint,
    compute_pre_score,
    diff_lifecycle_snapshot,
    score_to_severity,
)
from copymaster.triage.vlm_router import VLMTriageRouter

logger = logging.getLogger(__name__)


@dataclass
class ScanSummary:
    brand_name: str
    generated_count: int = 0
    registered_count: int = 0
    defensive_suppressed: int = 0
    parked_count: int = 0
    inspected_count: int = 0
    vlm_triaged_count: int = 0
    alerts_created: int = 0
    candidate_ids: list[int] = field(default_factory=list)


class PhishHuntingPipeline:
    """Orchestrates Discovery -> Infra Enrichment -> Visual Inspection -> VLM Triage -> Alerting."""

    def __init__(
        self,
        settings: Settings | None = None,
        storage: ArtifactStorage | None = None,
        dns_resolver: AsyncDNSResolver | None = None,
        rdap_client: AsyncRDAPClient | None = None,
        asn_lookup: AsyncASNLookup | None = None,
        noise_filter: NoiseFilter | None = None,
        browser_inspector: BrowserInspector | None = None,
        vlm_provider: str | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.storage = storage or get_storage(self.settings)
        self.dns = dns_resolver or AsyncDNSResolver(self.settings)
        self.rdap = rdap_client or AsyncRDAPClient()
        self.asn = asn_lookup or AsyncASNLookup()
        self.noise_filter = noise_filter or NoiseFilter(self.settings.rules_dir)
        self.browser = browser_inspector or BrowserInspector(self.settings)
        self.vlm_provider = vlm_provider

    async def process_candidate(
        self,
        session: AsyncSession,
        brand: Brand,
        discovered: DiscoveredCandidate,
        dns_records: DNSRecords | None = None,
        rdap_info: RDAPInfo | None = None,
        asn_info: ASNInfo | None = None,
        run_inspection: bool = True,
        run_vlm: bool = True,
        inspect_url_override: str | None = None,
    ) -> tuple[CandidateDomain, Inspection | None, Alert | None]:
        """Run Stages 2–4 for a single discovered candidate and persist results."""
        now = datetime.now(UTC)
        records = dns_records if dns_records is not None else await self.dns.resolve_domain(discovered.punycode)

        # Fetch or create persistent CandidateDomain record
        stmt = select(CandidateDomain).where(
            CandidateDomain.brand_id == brand.id,
            CandidateDomain.punycode == discovered.punycode,
        )
        candidate = (await session.execute(stmt)).scalar_one_or_none()
        if candidate is None:
            candidate = CandidateDomain(
                brand_id=brand.id,
                domain=discovered.domain,
                punycode=discovered.punycode,
                fuzzer=discovered.fuzzer,
                discovery_source=discovered.discovery_source,
                first_seen_at=now,
                last_seen_at=now,
            )
            session.add(candidate)
            await session.flush()
        else:
            candidate.last_seen_at = now
            if discovered.discovery_source == "ct_stream":
                candidate.discovery_source = "ct_stream"

        # Retrieve previous snapshot for lifecycle diffing
        prev_snap_stmt = (
            select(DomainSnapshot)
            .where(DomainSnapshot.candidate_id == candidate.id)
            .order_by(DomainSnapshot.captured_at.desc())
            .limit(1)
        )
        previous_snapshot = (await session.execute(prev_snap_stmt)).scalar_one_or_none()

        # Enrich RDAP & ASN for registered or CT-observed domains
        rdap = rdap_info if rdap_info is not None else (
            await self.rdap.lookup(discovered.punycode) if records.is_registered else RDAPInfo()
        )
        asn = asn_info if asn_info is not None else (
            await self.asn.lookup_ip(records.a[0]) if records.a else ASNInfo()
        )

        # Stage 2: Noise filter (allowlists, MarkMonitor, parking)
        noise = self.noise_filter.classify(
            domain=discovered.punycode,
            dns_records=records,
            rdap=rdap,
            asn=asn,
            allowlist_domains=brand.allowlist_domains or [],
            allowlist_mx_patterns=brand.allowlist_mx_patterns or [],
            allowlist_asns=brand.allowlist_asns or [],
        )

        # Lifecycle diffing
        new_events = diff_lifecycle_snapshot(
            previous=previous_snapshot,
            current_dns=records,
            current_noise=noise,
            current_tls_issuer=discovered.tls_issuer,
        )
        if new_events:
            existing_events = list(candidate.lifecycle_events or [])
            existing_events.extend(new_events)
            candidate.lifecycle_events = existing_events[-30:]
            candidate.has_lifecycle_change = True

        pre_score, pre_breakdown = compute_pre_score(
            domain=discovered.domain,
            fuzzer=discovered.fuzzer,
            discovery_source=discovered.discovery_source,
            dns_records=records,
            rdap=rdap,
            noise=noise,
            lifecycle_events=new_events,
            tls_issuer=discovered.tls_issuer,
        )

        # Persist Stage 2 enrichment fields
        candidate.is_registered = records.is_registered
        candidate.dns_a = records.a
        candidate.dns_aaaa = records.aaaa
        candidate.dns_mx = records.mx
        candidate.dns_ns = records.ns
        candidate.dns_txt = records.txt
        candidate.ip_asn = asn.asn
        candidate.ip_org = asn.org
        candidate.ip_country = asn.country
        candidate.registrar = rdap.registrar
        candidate.domain_created_at = rdap.created_at
        candidate.domain_age_days = rdap.age_days
        candidate.noise_category = noise.category if noise.category != "unknown" else None
        candidate.noise_reason = noise.reason
        candidate.pre_score = pre_score
        candidate.final_score = pre_score
        candidate.score_breakdown = pre_breakdown

        if noise.category in {"allowlisted", "benign_defensive", "parked"}:
            candidate.status = noise.category
        elif not records.is_registered and discovered.discovery_source != "ct_stream":
            candidate.status = "new"
        else:
            candidate.status = "suspicious" if pre_score >= 50 else "active"

        # Save new snapshot if first time or fingerprint changed
        fp = compute_dns_fingerprint(records, discovered.tls_issuer)
        if previous_snapshot is None or previous_snapshot.dns_fingerprint != fp or new_events:
            session.add(
                DomainSnapshot(
                    candidate_id=candidate.id,
                    dns_fingerprint=fp,
                    dns_a=records.a,
                    dns_mx=records.mx,
                    dns_ns=records.ns,
                    tls_issuer=discovered.tls_issuer,
                    noise_category=candidate.noise_category,
                )
            )

        # Stage 3 & 4 gating: only inspect live non-defensive domains crossing threshold (or explicit override)
        should_inspect = (
            run_inspection
            and noise.category not in {"allowlisted", "benign_defensive"}
            and (
                inspect_url_override is not None
                or (
                    bool(records.a or records.aaaa)
                    and (pre_score >= self.settings.pre_score_inspect_threshold or bool(new_events))
                )
            )
        )

        inspection: Inspection | None = None
        if should_inspect:
            inspection = await self.inspect_and_triage(
                session=session,
                brand=brand,
                candidate=candidate,
                run_vlm=run_vlm,
                inspect_url_override=inspect_url_override,
            )

        # Create alert if final risk crosses alert threshold
        alert: Alert | None = None
        if (
            candidate.final_score >= self.settings.alert_min_score
            and candidate.status not in {"allowlisted", "benign_defensive", "dismissed"}
        ):
            severity = score_to_severity(candidate.final_score)
            verdict_str = inspection.vlm_verdict if inspection and inspection.vlm_verdict else candidate.status
            summary_parts = [f"Status: {verdict_str} (Score {candidate.final_score}/100)."]
            if inspection and inspection.vlm_reasoning:
                summary_parts.append(" ".join(inspection.vlm_reasoning[:2]))
            elif new_events:
                summary_parts.append(f"Lifecycle event: {new_events[0]['detail']}")

            alert = Alert(
                candidate_id=candidate.id,
                inspection_id=inspection.id if inspection else None,
                severity=severity,
                title=f"Look-alike threat detected for {brand.name}: {candidate.domain}",
                summary=" ".join(summary_parts),
                risk_score=candidate.final_score,
            )
            session.add(alert)
            await session.flush()
            await dispatch_alert(alert, brand, candidate, self.settings)

        await session.flush()
        return candidate, inspection, alert

    async def inspect_and_triage(
        self,
        session: AsyncSession,
        brand: Brand,
        candidate: CandidateDomain,
        run_vlm: bool = True,
        inspect_url_override: str | None = None,
    ) -> Inspection:
        """Execute Stage 3 (Sandboxed Playwright + Similarity) and Stage 4 (VLM Triage)."""
        target_url = inspect_url_override or f"https://{candidate.punycode}"
        capture = await self.browser.inspect_url(target_url)

        # Retry plain HTTP if HTTPS failed without explicit override
        if capture.error and not capture.html and inspect_url_override is None and target_url.startswith("https://"):
            http_capture = await self.browser.inspect_url(f"http://{candidate.punycode}")
            if http_capture.html or http_capture.screenshot_bytes:
                capture = http_capture

        # Re-check HTML parking markers after rendering
        if capture.html and candidate.noise_category is None:
            html_noise = self.noise_filter.classify(
                domain=candidate.punycode,
                dns_records=DNSRecords(
                    is_registered=candidate.is_registered,
                    a=candidate.dns_a or [],
                    mx=candidate.dns_mx or [],
                    ns=candidate.dns_ns or [],
                ),
                html_text=capture.dom.visible_text_snippet,
            )
            if html_noise.category == "parked":
                candidate.noise_category = "parked"
                candidate.noise_reason = html_noise.reason

        screenshot_key: str | None = None
        if capture.screenshot_bytes:
            ts = int(datetime.now(UTC).timestamp())
            screenshot_key = f"inspections/cand_{candidate.id}_{ts}.png"
            await self.storage.put_bytes(screenshot_key, capture.screenshot_bytes, content_type="image/png")

        visual_sim = compute_visual_similarity(
            capture.phash,
            brand.baseline_phash,
            capture.dhash,
            brand.baseline_dhash,
        )
        dom_sim = compute_simhash_similarity(capture.dom.dom_simhash, brand.baseline_dom_simhash)
        favicon_match = bool(
            capture.favicon_hash and brand.baseline_favicon_hash and capture.favicon_hash == brand.baseline_favicon_hash
        )

        # Stage 4: VLM Triage
        vlm_verdict = None
        vlm_provider_used: str | None = None
        vlm_model_used: str | None = None

        should_vlm = run_vlm and bool(capture.html or capture.screenshot_bytes) and (
            candidate.pre_score >= self.settings.pre_score_vlm_threshold
            or capture.dom.has_password_field
            or visual_sim >= 0.65
            or inspect_url_override is not None
        )
        if should_vlm:
            router = VLMTriageRouter(self.settings, provider_override=self.vlm_provider)
            triage_context = {
                "target_brand": brand.name,
                "legitimate_primary_domain": brand.primary_domain,
                "legitimate_baseline_title": brand.baseline_title,
                "candidate_domain": candidate.domain,
                "candidate_punycode": candidate.punycode,
                "mutation_type": candidate.fuzzer,
                "discovery_source": candidate.discovery_source,
                "domain_age_days": candidate.domain_age_days,
                "registrar": candidate.registrar,
                "dns_a": candidate.dns_a,
                "dns_mx": candidate.dns_mx,
                "tls_issuer": capture.tls_issuer,
                "final_url": capture.final_url,
                "http_status": capture.http_status,
                "page_title": capture.dom.title,
                "has_password_field": capture.dom.has_password_field,
                "has_otp_field": capture.dom.has_otp_field,
                "form_fields": capture.dom.form_field_names,
                "external_form_actions": capture.dom.external_form_actions,
                "visual_similarity": visual_sim,
                "dom_similarity": dom_sim,
                "favicon_match": favicon_match,
                "dom_snippet": capture.dom.visible_text_snippet[:1500],
            }
            vlm_verdict, vlm_provider_used, vlm_model_used = await router.triage(
                triage_context, screenshot_bytes=capture.screenshot_bytes
            )

        inspection = Inspection(
            candidate_id=candidate.id,
            target_url=capture.target_url,
            final_url=capture.final_url,
            redirect_chain=capture.redirect_chain,
            http_status=capture.http_status,
            response_headers=capture.response_headers,
            page_title=capture.dom.title,
            tls_subject=capture.tls_subject,
            tls_issuer=capture.tls_issuer,
            screenshot_key=screenshot_key,
            dom_snippet=capture.dom.visible_text_snippet,
            favicon_hash=capture.favicon_hash,
            phash=capture.phash,
            dhash=capture.dhash,
            dom_simhash=capture.dom.dom_simhash,
            visual_similarity=visual_sim,
            dom_similarity=dom_sim,
            favicon_match=favicon_match,
            has_password_field=capture.dom.has_password_field,
            has_otp_field=capture.dom.has_otp_field,
            external_form_actions=capture.dom.external_form_actions,
            vlm_provider=vlm_provider_used,
            vlm_model=vlm_model_used,
            vlm_verdict=vlm_verdict.verdict if vlm_verdict else None,
            vlm_impersonated_brand=vlm_verdict.impersonated_brand if vlm_verdict else None,
            vlm_credential_intent=vlm_verdict.credential_harvesting_intent if vlm_verdict else None,
            vlm_visual_impersonation=vlm_verdict.visual_impersonation_detected if vlm_verdict else None,
            vlm_confidence=vlm_verdict.confidence if vlm_verdict else None,
            vlm_reasoning=vlm_verdict.reasoning if vlm_verdict else [],
            vlm_recommended_action=vlm_verdict.recommended_action if vlm_verdict else None,
            error=capture.error,
        )
        session.add(inspection)
        await session.flush()

        final_score, new_status, final_breakdown = compute_composite_score(
            pre_score=candidate.pre_score,
            pre_breakdown=candidate.score_breakdown or {},
            visual_similarity=visual_sim,
            dom_similarity=dom_sim,
            favicon_match=favicon_match,
            has_password_field=capture.dom.has_password_field,
            has_otp_field=capture.dom.has_otp_field,
            external_form_actions=capture.dom.external_form_actions,
            vlm_verdict=vlm_verdict,
        )
        candidate.final_score = final_score
        candidate.status = new_status
        candidate.score_breakdown = final_breakdown
        await session.flush()
        return inspection

    async def scan_brand(
        self,
        session: AsyncSession,
        brand: Brand,
        include_dictionary: bool = False,
        max_candidates: int | None = None,
        run_inspection: bool = True,
        run_vlm: bool = True,
    ) -> ScanSummary:
        """Run a full active dnstwist scan + enrichment + inspection + VLM triage for a Brand."""
        discovered = generate_dnstwist_candidates(
            primary_domain=brand.primary_domain,
            brand_id=brand.id,
            include_dictionary=include_dictionary,
            tlds=brand.tlds or None,
            max_candidates=max_candidates,
        )

        summary = ScanSummary(brand_name=brand.name, generated_count=len(discovered))
        dns_map = await self.dns.resolve_many([d.punycode for d in discovered])

        for item in discovered:
            records = dns_map.get(item.punycode, DNSRecords())
            if not records.is_registered:
                continue
            summary.registered_count += 1
            cand, insp, alert = await self.process_candidate(
                session=session,
                brand=brand,
                discovered=item,
                dns_records=records,
                run_inspection=run_inspection,
                run_vlm=run_vlm,
            )
            summary.candidate_ids.append(cand.id)
            if cand.status in {"benign_defensive", "allowlisted"}:
                summary.defensive_suppressed += 1
            elif cand.status == "parked":
                summary.parked_count += 1
            if insp is not None:
                summary.inspected_count += 1
                if insp.vlm_verdict is not None:
                    summary.vlm_triaged_count += 1
            if alert is not None:
                summary.alerts_created += 1

        return summary
