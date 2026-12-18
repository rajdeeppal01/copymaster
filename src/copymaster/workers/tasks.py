"""ARQ async Redis background worker tasks and recurring cron jobs for production scaling."""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select

from copymaster.core.config import get_settings
from copymaster.core.database import init_db, session_scope
from copymaster.core.models import Brand, CandidateDomain
from copymaster.core.schemas import DiscoveredCandidate
from copymaster.core.storage import get_storage
from copymaster.inspection.baseline import capture_brand_baseline
from copymaster.pipeline import PhishHuntingPipeline

logger = logging.getLogger(__name__)


async def task_scan_brand(
    ctx: dict[str, Any],
    brand_id: int,
    include_dictionary: bool = False,
    max_candidates: int | None = None,
    run_inspection: bool = True,
    run_vlm: bool = True,
) -> dict[str, Any]:
    """ARQ background task to run a complete active scan for a single brand."""
    pipeline = ctx.get("pipeline") or PhishHuntingPipeline()
    async with session_scope() as session:
        brand = (await session.execute(select(Brand).where(Brand.id == brand_id))).scalar_one_or_none()
        if brand is None:
            return {"error": f"Brand {brand_id} not found"}
        summary = await pipeline.scan_brand(
            session=session,
            brand=brand,
            include_dictionary=include_dictionary,
            max_candidates=max_candidates,
            run_inspection=run_inspection,
            run_vlm=run_vlm,
        )
        return {
            "brand": summary.brand_name,
            "generated": summary.generated_count,
            "registered": summary.registered_count,
            "inspected": summary.inspected_count,
            "alerts": summary.alerts_created,
        }


async def task_process_ct_candidate(ctx: dict[str, Any], candidate_payload: dict[str, Any]) -> dict[str, Any]:
    """ARQ background task to enrich, inspect, and triage a single CT-log hit."""
    discovered = DiscoveredCandidate.model_validate(candidate_payload)
    if discovered.brand_id is None:
        return {"skipped": "missing brand_id"}

    pipeline = ctx.get("pipeline") or PhishHuntingPipeline()
    async with session_scope() as session:
        brand = (
            await session.execute(select(Brand).where(Brand.id == discovered.brand_id))
        ).scalar_one_or_none()
        if brand is None:
            return {"error": f"Brand {discovered.brand_id} not found"}
        cand, insp, alert = await pipeline.process_candidate(session=session, brand=brand, discovered=discovered)
        return {
            "candidate_id": cand.id,
            "domain": cand.domain,
            "score": cand.final_score,
            "status": cand.status,
            "vlm_verdict": insp.vlm_verdict if insp else None,
            "alert_id": alert.id if alert else None,
        }


async def task_inspect_candidate(ctx: dict[str, Any], candidate_id: int) -> dict[str, Any]:
    """ARQ background task to force re-inspection + VLM triage on a specific candidate."""
    pipeline = ctx.get("pipeline") or PhishHuntingPipeline()
    async with session_scope() as session:
        cand = (
            await session.execute(select(CandidateDomain).where(CandidateDomain.id == candidate_id))
        ).scalar_one_or_none()
        if cand is None:
            return {"error": f"Candidate {candidate_id} not found"}
        brand = (await session.execute(select(Brand).where(Brand.id == cand.brand_id))).scalar_one()
        insp = await pipeline.inspect_and_triage(session=session, brand=brand, candidate=cand)
        return {"inspection_id": insp.id, "score": cand.final_score, "verdict": insp.vlm_verdict}


async def cron_rescan_all_brands(ctx: dict[str, Any]) -> dict[str, Any]:
    """Scheduled recurring scan across all watched brands to detect newly active look-alikes."""
    settings = get_settings()
    pipeline = ctx.get("pipeline") or PhishHuntingPipeline(settings=settings)
    results: list[dict[str, Any]] = []

    async with session_scope() as session:
        brands = list((await session.execute(select(Brand).order_by(Brand.id.asc()))).scalars().all())
        for brand in brands:
            try:
                summary = await pipeline.scan_brand(
                    session=session,
                    brand=brand,
                    include_dictionary=False,
                    max_candidates=settings.scan_max_candidates_scheduled,
                    run_inspection=True,
                    run_vlm=True,
                )
                results.append(
                    {
                        "brand_id": brand.id,
                        "brand": brand.name,
                        "registered": summary.registered_count,
                        "inspected": summary.inspected_count,
                        "alerts": summary.alerts_created,
                    }
                )
            except Exception as exc:
                logger.exception("Scheduled scan failed for brand %s: %s", brand.name, exc)
                results.append({"brand_id": brand.id, "brand": brand.name, "error": str(exc)})

    logger.info("Scheduled rescan completed across %d brand(s)", len(results))
    return {"brands_scanned": len(results), "results": results}


async def cron_refresh_stale_baselines(ctx: dict[str, Any]) -> dict[str, Any]:
    """Scheduled weekly job refreshing legitimate brand visual baselines older than baseline_max_age_days."""
    settings = get_settings()
    cutoff = datetime.now(UTC) - timedelta(days=settings.baseline_max_age_days)
    storage = ctx.get("storage") or get_storage(settings)
    inspector = ctx.get("inspector")
    refreshed: list[str] = []

    async with session_scope() as session:
        brands = list((await session.execute(select(Brand).order_by(Brand.id.asc()))).scalars().all())
        for brand in brands:
            updated_at = brand.baseline_updated_at
            if updated_at is not None and updated_at.tzinfo is None:
                updated_at = updated_at.replace(tzinfo=UTC)
            if updated_at is not None and updated_at >= cutoff:
                continue
            try:
                await capture_brand_baseline(brand=brand, storage=storage, inspector=inspector)
                refreshed.append(brand.primary_domain)
            except Exception as exc:
                logger.warning("Baseline refresh failed for %s: %s", brand.primary_domain, exc)

    logger.info("Refreshed %d stale brand baseline(s)", len(refreshed))
    return {"refreshed_count": len(refreshed), "domains": refreshed}


async def startup(ctx: dict[str, Any]) -> None:
    await init_db()
    logger.info("CopyMaster ARQ worker initialized")


def _parse_redis_settings() -> Any:
    try:
        from urllib.parse import urlparse

        from arq.connections import RedisSettings

        parsed = urlparse(get_settings().redis_url)
        return RedisSettings(
            host=parsed.hostname or "localhost",
            port=parsed.port or 6379,
            database=int((parsed.path or "/0").lstrip("/") or 0),
            password=parsed.password,
        )
    except ImportError:
        return None


def _build_cron_jobs() -> list[Any]:
    try:
        from arq import cron

        hour = get_settings().scan_cron_hour_utc
        return [
            cron(cron_rescan_all_brands, hour={hour}, minute={0}),
            cron(cron_refresh_stale_baselines, weekday={6}, hour={(hour + 1) % 24}, minute={0}),
        ]
    except ImportError:
        return []


class WorkerSettings:
    functions = [task_scan_brand, task_process_ct_candidate, task_inspect_candidate]
    cron_jobs = _build_cron_jobs()
    on_startup = startup
    redis_settings = _parse_redis_settings()
