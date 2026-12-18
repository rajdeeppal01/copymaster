"""Candidate domain query, re-inspection, verdict override, CSV export, and evidence ZIP download."""

from __future__ import annotations

import csv
import io

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response, StreamingResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from copymaster.core.auth import require_api_auth
from copymaster.core.database import get_db
from copymaster.core.models import Brand, CandidateDomain, Inspection
from copymaster.core.schemas import CandidateRead, InspectionRead, VerdictOverrideRequest
from copymaster.core.storage import get_storage
from copymaster.pipeline import PhishHuntingPipeline
from copymaster.triage.evidence import build_evidence_bundle_zip

router = APIRouter(prefix="/api/domains", tags=["domains"], dependencies=[Depends(require_api_auth)])


@router.get("", response_model=list[CandidateRead])
async def list_domains(
    brand_id: int | None = None,
    status: str | None = None,
    min_score: int = Query(default=0, ge=0, le=100),
    hide_noise: bool = False,
    limit: int = Query(default=100, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
) -> list[CandidateDomain]:
    stmt = select(CandidateDomain).where(CandidateDomain.final_score >= min_score)
    if brand_id is not None:
        stmt = stmt.where(CandidateDomain.brand_id == brand_id)
    if status:
        stmt = stmt.where(CandidateDomain.status == status)
    if hide_noise:
        stmt = stmt.where(CandidateDomain.status.notin_(["allowlisted", "benign_defensive", "parked", "dismissed"]))
    stmt = stmt.order_by(CandidateDomain.final_score.desc(), CandidateDomain.last_seen_at.desc()).limit(limit)
    return list((await db.execute(stmt)).scalars().all())


@router.get("/export.csv")
async def export_domains_csv(
    brand_id: int | None = None,
    min_score: int = 0,
    db: AsyncSession = Depends(get_db),
) -> StreamingResponse:
    stmt = select(CandidateDomain).where(CandidateDomain.final_score >= min_score)
    if brand_id is not None:
        stmt = stmt.where(CandidateDomain.brand_id == brand_id)
    stmt = stmt.order_by(CandidateDomain.final_score.desc())
    rows = list((await db.execute(stmt)).scalars().all())

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        ["id", "brand_id", "domain", "punycode", "fuzzer", "source", "status", "pre_score", "final_score", "dns_a", "dns_mx", "registrar", "age_days"]
    )
    for r in rows:
        writer.writerow(
            [
                r.id,
                r.brand_id,
                r.domain,
                r.punycode,
                r.fuzzer,
                r.discovery_source,
                r.status,
                r.pre_score,
                r.final_score,
                ";".join(r.dns_a or []),
                ";".join(r.dns_mx or []),
                r.registrar or "",
                r.domain_age_days if r.domain_age_days is not None else "",
            ]
        )
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="copymaster_domains.csv"'},
    )


@router.get("/{candidate_id}", response_model=CandidateRead)
async def get_domain(candidate_id: int, db: AsyncSession = Depends(get_db)) -> CandidateDomain:
    cand = (
        await db.execute(select(CandidateDomain).where(CandidateDomain.id == candidate_id))
    ).scalar_one_or_none()
    if not cand:
        raise HTTPException(status_code=404, detail="Candidate domain not found")
    return cand


@router.get("/{candidate_id}/inspections", response_model=list[InspectionRead])
async def list_domain_inspections(candidate_id: int, db: AsyncSession = Depends(get_db)) -> list[Inspection]:
    stmt = (
        select(Inspection)
        .where(Inspection.candidate_id == candidate_id)
        .order_by(Inspection.inspected_at.desc())
    )
    return list((await db.execute(stmt)).scalars().all())


@router.post("/{candidate_id}/inspect", response_model=InspectionRead)
async def trigger_domain_inspection(
    candidate_id: int,
    run_vlm: bool = True,
    db: AsyncSession = Depends(get_db),
) -> Inspection:
    cand = (
        await db.execute(select(CandidateDomain).where(CandidateDomain.id == candidate_id))
    ).scalar_one_or_none()
    if not cand:
        raise HTTPException(status_code=404, detail="Candidate domain not found")
    brand = (await db.execute(select(Brand).where(Brand.id == cand.brand_id))).scalar_one()
    pipeline = PhishHuntingPipeline()
    inspection = await pipeline.inspect_and_triage(session=db, brand=brand, candidate=cand, run_vlm=run_vlm)
    await db.refresh(inspection)
    return inspection


@router.patch("/{candidate_id}/verdict", response_model=CandidateRead)
async def override_verdict(
    candidate_id: int,
    payload: VerdictOverrideRequest,
    db: AsyncSession = Depends(get_db),
) -> CandidateDomain:
    cand = (
        await db.execute(select(CandidateDomain).where(CandidateDomain.id == candidate_id))
    ).scalar_one_or_none()
    if not cand:
        raise HTTPException(status_code=404, detail="Candidate domain not found")
    cand.status = payload.status
    if payload.note:
        cand.noise_reason = payload.note
    if payload.status in {"allowlisted", "benign_defensive", "dismissed"}:
        cand.final_score = 0
    await db.flush()
    await db.refresh(cand)
    return cand


@router.get("/{candidate_id}/evidence.zip")
async def download_evidence_zip(candidate_id: int, db: AsyncSession = Depends(get_db)) -> Response:
    cand = (
        await db.execute(select(CandidateDomain).where(CandidateDomain.id == candidate_id))
    ).scalar_one_or_none()
    if not cand:
        raise HTTPException(status_code=404, detail="Candidate domain not found")
    brand = (await db.execute(select(Brand).where(Brand.id == cand.brand_id))).scalar_one()
    latest_insp = (
        await db.execute(
            select(Inspection)
            .where(Inspection.candidate_id == candidate_id)
            .order_by(Inspection.inspected_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()

    zip_bytes = await build_evidence_bundle_zip(brand, cand, latest_insp, storage=get_storage())
    safe_name = cand.punycode.replace("/", "_").replace(":", "_")
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="evidence_{safe_name}.zip"'},
    )
