"""FastAPI HTMX + Tailwind dashboard routes."""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, BackgroundTasks, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from copymaster.api.routes_brands import _run_brand_scan_bg
from copymaster.core.auth import (
    SESSION_COOKIE_NAME,
    create_session_token,
    require_ui_auth,
    verify_admin_credentials,
)
from copymaster.core.config import get_settings
from copymaster.core.database import get_db
from copymaster.core.models import Alert, Brand, CandidateDomain, DomainSnapshot, Inspection
from copymaster.core.schemas import ScanRequest
from copymaster.discovery.normalize import extract_sld, to_punycode
from copymaster.pipeline import PhishHuntingPipeline

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

auth_router = APIRouter(tags=["auth"])
router = APIRouter(tags=["ui"], dependencies=[Depends(require_ui_auth)])


@auth_router.get("/login", response_class=HTMLResponse)
async def login_page(request: Request, next: str = "/") -> HTMLResponse:
    safe_next = next if next.startswith("/") and not next.startswith("//") else "/"
    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={"next_url": safe_next, "error": None},
    )


@auth_router.post("/login", response_model=None)
async def login_submit(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    next_url: str = Form(default="/"),
) -> HTMLResponse | RedirectResponse:
    safe_next = next_url if next_url.startswith("/") and not next_url.startswith("//") else "/"
    settings = get_settings()
    if not verify_admin_credentials(username, password, settings):
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={"next_url": safe_next, "error": "Invalid username or password."},
            status_code=401,
        )
    token = create_session_token(username.strip(), settings)
    resp = RedirectResponse(url=safe_next, status_code=303)
    resp.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=settings.session_ttl_seconds,
        httponly=True,
        samesite="lax",
        secure=settings.env == "production",
    )
    return resp


@auth_router.post("/logout")
async def logout_submit() -> RedirectResponse:
    resp = RedirectResponse(url="/login", status_code=303)
    resp.delete_cookie(SESSION_COOKIE_NAME)
    return resp


@router.get("/", response_class=HTMLResponse)
async def dashboard_home(
    request: Request,
    brand_id: int | None = None,
    hide_noise: bool = True,
    db: AsyncSession = Depends(get_db),
) -> HTMLResponse:
    brands = list((await db.execute(select(Brand).order_by(Brand.created_at.desc()))).scalars().all())
    brands_by_id = {b.id: b for b in brands}

    cand_stmt = select(CandidateDomain)
    if brand_id is not None:
        cand_stmt = cand_stmt.where(CandidateDomain.brand_id == brand_id)
    if hide_noise:
        cand_stmt = cand_stmt.where(
            CandidateDomain.status.notin_(["allowlisted", "benign_defensive", "dismissed"])
        )
    candidates = list(
        (
            await db.execute(
                cand_stmt.order_by(CandidateDomain.final_score.desc(), CandidateDomain.last_seen_at.desc()).limit(100)
            )
        )
        .scalars()
        .all()
    )

    alerts = list(
        (await db.execute(select(Alert).order_by(Alert.created_at.desc()).limit(15))).scalars().all()
    )

    total_candidates = (await db.execute(select(func.count(CandidateDomain.id)))).scalar() or 0
    high_risk_count = (
        await db.execute(select(func.count(CandidateDomain.id)).where(CandidateDomain.final_score >= 65))
    ).scalar() or 0
    suppressed_count = (
        await db.execute(
            select(func.count(CandidateDomain.id)).where(
                CandidateDomain.status.in_(["allowlisted", "benign_defensive", "parked"])
            )
        )
    ).scalar() or 0
    open_alerts = (
        await db.execute(select(func.count(Alert.id)).where(Alert.acknowledged.is_(False)))
    ).scalar() or 0

    settings = get_settings()
    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            "brands": brands,
            "brands_by_id": brands_by_id,
            "candidates": candidates,
            "alerts": alerts,
            "selected_brand_id": brand_id,
            "hide_noise": hide_noise,
            "stats": {
                "brands": len(brands),
                "total_candidates": total_candidates,
                "high_risk": high_risk_count,
                "suppressed": suppressed_count,
                "open_alerts": open_alerts,
            },
            "vlm_provider": settings.vlm_provider,
            "vlm_model": settings.gemini_model if settings.vlm_provider == "gemini" else settings.openai_model,
        },
    )


@router.get("/ui/candidates-table", response_class=HTMLResponse)
async def candidates_table_partial(
    request: Request,
    brand_id: int | None = None,
    status: str | None = None,
    hide_noise: bool = True,
    db: AsyncSession = Depends(get_db),
) -> HTMLResponse:
    brands = list((await db.execute(select(Brand))).scalars().all())
    brands_by_id = {b.id: b for b in brands}

    stmt = select(CandidateDomain)
    if brand_id is not None:
        stmt = stmt.where(CandidateDomain.brand_id == brand_id)
    if status:
        stmt = stmt.where(CandidateDomain.status == status)
    elif hide_noise:
        stmt = stmt.where(CandidateDomain.status.notin_(["allowlisted", "benign_defensive", "dismissed"]))
    candidates = list(
        (await db.execute(stmt.order_by(CandidateDomain.final_score.desc(), CandidateDomain.last_seen_at.desc()).limit(100)))
        .scalars()
        .all()
    )
    return templates.TemplateResponse(
        request=request,
        name="partials/candidates_table.html",
        context={"candidates": candidates, "brands_by_id": brands_by_id},
    )


@router.get("/domains/{candidate_id}", response_class=HTMLResponse)
async def domain_detail_page(
    request: Request,
    candidate_id: int,
    db: AsyncSession = Depends(get_db),
) -> HTMLResponse:
    cand = (
        await db.execute(select(CandidateDomain).where(CandidateDomain.id == candidate_id))
    ).scalar_one_or_none()
    if not cand:
        raise HTTPException(status_code=404, detail="Candidate domain not found")
    brand = (await db.execute(select(Brand).where(Brand.id == cand.brand_id))).scalar_one()
    inspections = list(
        (
            await db.execute(
                select(Inspection)
                .where(Inspection.candidate_id == candidate_id)
                .order_by(Inspection.inspected_at.desc())
                .limit(10)
            )
        )
        .scalars()
        .all()
    )
    snapshots = list(
        (
            await db.execute(
                select(DomainSnapshot)
                .where(DomainSnapshot.candidate_id == candidate_id)
                .order_by(DomainSnapshot.captured_at.desc())
                .limit(15)
            )
        )
        .scalars()
        .all()
    )
    return templates.TemplateResponse(
        request=request,
        name="domain_detail.html",
        context={
            "candidate": cand,
            "brand": brand,
            "latest_inspection": inspections[0] if inspections else None,
            "inspections": inspections,
            "snapshots": snapshots,
        },
    )


@router.post("/ui/brands")
async def ui_create_brand(
    name: str = Form(...),
    primary_domain: str = Form(...),
    keywords: str = Form(default=""),
    allowlist_domains: str = Form(default=""),
    db: AsyncSession = Depends(get_db),
) -> RedirectResponse:
    primary = to_punycode(primary_domain)
    existing = (
        await db.execute(select(Brand).where(Brand.primary_domain == primary))
    ).scalar_one_or_none()
    if existing is None:
        kw_list = [k.strip().lower() for k in keywords.split(",") if k.strip()]
        if not kw_list:
            sld = extract_sld(primary)
            kw_list = [sld] if sld else []
        allow_list = list(
            dict.fromkeys([to_punycode(d) for d in allowlist_domains.split(",") if d.strip()] + [primary])
        )
        db.add(
            Brand(
                name=name.strip(),
                primary_domain=primary,
                keywords=kw_list,
                allowlist_domains=allow_list,
                tlds=["com", "net", "org", "co", "io", "xyz"],
            )
        )
        await db.flush()
    return RedirectResponse(url="/", status_code=303)


@router.post("/ui/brands/{brand_id}/scan", response_class=HTMLResponse)
async def ui_trigger_scan(
    brand_id: int,
    background_tasks: BackgroundTasks,
    max_candidates: int = Form(default=150),
    db: AsyncSession = Depends(get_db),
) -> HTMLResponse:
    brand = (await db.execute(select(Brand).where(Brand.id == brand_id))).scalar_one_or_none()
    if not brand:
        raise HTTPException(status_code=404, detail="Brand not found")
    background_tasks.add_task(
        _run_brand_scan_bg,
        brand_id,
        ScanRequest(max_candidates=max_candidates, run_inspection=True, run_vlm=True),
    )
    return HTMLResponse(
        f'<span class="text-xs px-2 py-1 rounded bg-emerald-500/20 text-emerald-300">'
        f"Scan queued for {brand.name} (max {max_candidates})"
        f"</span>"
    )


@router.post("/ui/domains/{candidate_id}/verdict")
async def ui_override_verdict(
    candidate_id: int,
    status: str = Form(...),
    db: AsyncSession = Depends(get_db),
) -> RedirectResponse:
    cand = (
        await db.execute(select(CandidateDomain).where(CandidateDomain.id == candidate_id))
    ).scalar_one_or_none()
    if cand:
        cand.status = status
        if status in {"allowlisted", "benign_defensive", "dismissed"}:
            cand.final_score = 0
        await db.flush()
    return RedirectResponse(url=f"/domains/{candidate_id}", status_code=303)


@router.post("/ui/domains/{candidate_id}/inspect")
async def ui_re_inspect_domain(
    candidate_id: int,
    db: AsyncSession = Depends(get_db),
) -> RedirectResponse:
    cand = (
        await db.execute(select(CandidateDomain).where(CandidateDomain.id == candidate_id))
    ).scalar_one_or_none()
    if not cand:
        raise HTTPException(status_code=404, detail="Candidate domain not found")
    brand = (await db.execute(select(Brand).where(Brand.id == cand.brand_id))).scalar_one()
    pipeline = PhishHuntingPipeline()
    await pipeline.inspect_and_triage(session=db, brand=brand, candidate=cand, run_vlm=True)
    return RedirectResponse(url=f"/domains/{candidate_id}", status_code=303)
