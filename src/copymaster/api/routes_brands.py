"""Brand watchlist CRUD, baseline snapshotting, and on-demand active scan endpoints."""

from __future__ import annotations

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from copymaster.alerting.stix_export import build_stix_bundle
from copymaster.core.auth import require_api_auth
from copymaster.core.database import get_db, session_scope
from copymaster.core.models import Brand, CandidateDomain
from copymaster.core.schemas import BrandCreate, BrandRead, ScanRequest
from copymaster.core.storage import get_storage
from copymaster.discovery.normalize import extract_sld, to_punycode
from copymaster.inspection.baseline import capture_brand_baseline
from copymaster.pipeline import PhishHuntingPipeline

router = APIRouter(prefix="/api/brands", tags=["brands"], dependencies=[Depends(require_api_auth)])


@router.get("", response_model=list[BrandRead])
async def list_brands(db: AsyncSession = Depends(get_db)) -> list[Brand]:
    result = await db.execute(select(Brand).order_by(Brand.created_at.desc()))
    return list(result.scalars().all())


@router.post("", response_model=BrandRead, status_code=201)
async def create_brand(payload: BrandCreate, db: AsyncSession = Depends(get_db)) -> Brand:
    primary = to_punycode(payload.primary_domain)
    existing = (
        await db.execute(select(Brand).where(Brand.primary_domain == primary))
    ).scalar_one_or_none()
    if existing:
        raise HTTPException(status_code=409, detail=f"Brand with primary domain '{primary}' already exists")

    keywords = list(dict.fromkeys([k.strip().lower() for k in payload.keywords if k.strip()]))
    if not keywords:
        sld = extract_sld(primary)
        if sld:
            keywords = [sld]

    allow_domains = list(dict.fromkeys([to_punycode(d) for d in payload.allowlist_domains if d.strip()] + [primary]))

    brand = Brand(
        name=payload.name.strip(),
        primary_domain=primary,
        keywords=keywords,
        allowlist_domains=allow_domains,
        allowlist_mx_patterns=payload.allowlist_mx_patterns,
        allowlist_asns=payload.allowlist_asns,
        tlds=payload.tlds,
    )
    db.add(brand)
    await db.flush()
    await db.refresh(brand)
    return brand


@router.get("/{brand_id}", response_model=BrandRead)
async def get_brand(brand_id: int, db: AsyncSession = Depends(get_db)) -> Brand:
    brand = (await db.execute(select(Brand).where(Brand.id == brand_id))).scalar_one_or_none()
    if not brand:
        raise HTTPException(status_code=404, detail="Brand not found")
    return brand


@router.delete("/{brand_id}", status_code=204)
async def delete_brand(brand_id: int, db: AsyncSession = Depends(get_db)) -> None:
    brand = (await db.execute(select(Brand).where(Brand.id == brand_id))).scalar_one_or_none()
    if not brand:
        raise HTTPException(status_code=404, detail="Brand not found")
    await db.delete(brand)


@router.post("/{brand_id}/baseline", response_model=BrandRead)
async def refresh_baseline(brand_id: int, db: AsyncSession = Depends(get_db)) -> Brand:
    brand = (await db.execute(select(Brand).where(Brand.id == brand_id))).scalar_one_or_none()
    if not brand:
        raise HTTPException(status_code=404, detail="Brand not found")
    await capture_brand_baseline(brand, storage=get_storage())
    await db.flush()
    await db.refresh(brand)
    return brand


async def _run_brand_scan_bg(brand_id: int, req: ScanRequest) -> None:
    pipeline = PhishHuntingPipeline(vlm_provider=req.vlm_provider)
    async with session_scope() as session:
        brand = (await session.execute(select(Brand).where(Brand.id == brand_id))).scalar_one_or_none()
        if brand is None:
            return
        await pipeline.scan_brand(
            session=session,
            brand=brand,
            include_dictionary=req.include_dictionary,
            max_candidates=req.max_candidates,
            run_inspection=req.run_inspection,
            run_vlm=req.run_vlm,
        )


@router.post("/{brand_id}/scan", status_code=202)
async def trigger_brand_scan(
    brand_id: int,
    payload: ScanRequest,
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
) -> dict:
    brand = (await db.execute(select(Brand).where(Brand.id == brand_id))).scalar_one_or_none()
    if not brand:
        raise HTTPException(status_code=404, detail="Brand not found")
    background_tasks.add_task(_run_brand_scan_bg, brand_id, payload)
    return {"status": "queued", "brand_id": brand_id, "brand": brand.name}


@router.get("/{brand_id}/stix")
async def export_brand_stix(
    brand_id: int,
    min_score: int = 50,
    db: AsyncSession = Depends(get_db),
) -> dict:
    brand = (await db.execute(select(Brand).where(Brand.id == brand_id))).scalar_one_or_none()
    if not brand:
        raise HTTPException(status_code=404, detail="Brand not found")
    stmt = (
        select(CandidateDomain)
        .where(
            CandidateDomain.brand_id == brand_id,
            CandidateDomain.final_score >= min_score,
            CandidateDomain.status.notin_(["allowlisted", "benign_defensive", "dismissed"]),
        )
        .order_by(CandidateDomain.final_score.desc())
    )
    candidates = list((await db.execute(stmt)).scalars().all())
    return build_stix_bundle(brand, candidates)
