"""ARQ async Redis background worker tasks for production horizontal scaling."""

from __future__ import annotations

import logging
from typing import Any

from sqlalchemy import select

from copymaster.core.config import get_settings
from copymaster.core.database import init_db, session_scope
from copymaster.core.models import Brand, CandidateDomain
from copymaster.core.schemas import DiscoveredCandidate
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
    """ARQ background task to run a complete active scan for a brand."""
    pipeline = PhishHuntingPipeline()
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

    pipeline = PhishHuntingPipeline()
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
    pipeline = PhishHuntingPipeline()
    async with session_scope() as session:
        cand = (
            await session.execute(select(CandidateDomain).where(CandidateDomain.id == candidate_id))
        ).scalar_one_or_none()
        if cand is None:
            return {"error": f"Candidate {candidate_id} not found"}
        brand = (await session.execute(select(Brand).where(Brand.id == cand.brand_id))).scalar_one()
        insp = await pipeline.inspect_and_triage(session=session, brand=brand, candidate=cand)
        return {"inspection_id": insp.id, "score": cand.final_score, "verdict": insp.vlm_verdict}


async def startup(ctx: dict[str, Any]) -> None:
    await init_db()
    logger.info("CopyMaster ARQ worker initialized")


def _parse_redis_settings() -> Any:
    from urllib.parse import urlparse

    from arq.connections import RedisSettings

    parsed = urlparse(get_settings().redis_url)
    return RedisSettings(
        host=parsed.hostname or "localhost",
        port=parsed.port or 6379,
        database=int((parsed.path or "/0").lstrip("/") or 0),
        password=parsed.password,
    )


class WorkerSettings:
    functions = [task_scan_brand, task_process_ct_candidate, task_inspect_candidate]
    on_startup = startup
    redis_settings = _parse_redis_settings()
