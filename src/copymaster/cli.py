"""Typer + Rich CLI for scanning, CT-log streaming, NRD importing, and running the web server."""

from __future__ import annotations

import asyncio
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table
from sqlalchemy import select

from copymaster.core.config import get_settings
from copymaster.core.database import close_db, init_db, session_scope
from copymaster.core.models import Brand, CandidateDomain
from copymaster.core.storage import get_storage
from copymaster.discovery.ct_stream import BrandDomainMatcher, BrandWatchTarget, stream_certstream_matches
from copymaster.discovery.normalize import extract_sld, to_punycode
from copymaster.discovery.nrd_importer import match_nrd_file
from copymaster.inspection.baseline import capture_brand_baseline
from copymaster.pipeline import PhishHuntingPipeline

app = typer.Typer(help="CopyMaster — Visual & LLM-Assisted Look-Alike Domain Threat-Hunting CLI")
console = Console()


async def _ensure_brand(domain: str, name: str | None = None) -> int:
    primary = to_punycode(domain)
    sld = extract_sld(primary)
    async with session_scope() as session:
        existing = (
            await session.execute(select(Brand).where(Brand.primary_domain == primary))
        ).scalar_one_or_none()
        if existing:
            return existing.id
        brand = Brand(
            name=name or (sld.capitalize() if sld else primary),
            primary_domain=primary,
            keywords=[sld] if sld else [primary],
            allowlist_domains=[primary],
            tlds=["com", "net", "org", "co", "io", "xyz"],
        )
        session.add(brand)
        await session.flush()
        return brand.id


@app.command()
def scan(
    domain: str = typer.Argument(..., help="Target primary domain to hunt look-alikes for (e.g. paypal.com)"),
    brand_name: str | None = typer.Option(None, "--name", help="Human-readable brand name"),
    max_candidates: int = typer.Option(120, "--max", help="Max dnstwist candidates to resolve"),
    dictionary: bool = typer.Option(False, "--dictionary", help="Include combosquatting dictionary words"),
    inspect: bool = typer.Option(True, "--inspect/--no-inspect", help="Run Playwright visual inspection"),
    vlm: bool = typer.Option(True, "--vlm/--no-vlm", help="Run VLM triage on suspicious live sites"),
    vlm_provider: str | None = typer.Option(None, "--vlm-provider", help="gemini | openai | ollama | mock"),
    baseline: bool = typer.Option(False, "--baseline", help="Capture fresh brand baseline screenshot first"),
) -> None:
    """Run an active dnstwist + DNS + RDAP + Visual + VLM threat-hunting scan."""

    async def _run() -> None:
        await init_db()
        try:
            brand_id = await _ensure_brand(domain, brand_name)
            pipeline = PhishHuntingPipeline(vlm_provider=vlm_provider)
            async with session_scope() as session:
                brand = (await session.execute(select(Brand).where(Brand.id == brand_id))).scalar_one()
                if baseline:
                    console.print(f"[cyan]Capturing legitimate baseline for https://{brand.primary_domain}...[/cyan]")
                    await capture_brand_baseline(brand, storage=get_storage())

                console.print(f"[bold cyan]Scanning look-alikes for {brand.name} ({brand.primary_domain})...[/bold cyan]")
                summary = await pipeline.scan_brand(
                    session=session,
                    brand=brand,
                    include_dictionary=dictionary,
                    max_candidates=max_candidates,
                    run_inspection=inspect,
                    run_vlm=vlm,
                )

                rows = list(
                    (
                        await session.execute(
                            select(CandidateDomain)
                            .where(CandidateDomain.brand_id == brand_id)
                            .order_by(CandidateDomain.final_score.desc())
                            .limit(40)
                        )
                    )
                    .scalars()
                    .all()
                )

            table = Table(title=f"CopyMaster Results — {summary.brand_name}")
            table.add_column("Domain", style="cyan")
            table.add_column("Fuzzer")
            table.add_column("Status")
            table.add_column("A / MX")
            table.add_column("Score", justify="right")

            for r in rows:
                dns_str = (r.dns_a[0] if r.dns_a else "—") + (f" | MX:{r.dns_mx[0]}" if r.dns_mx else "")
                score_style = "bold red" if r.final_score >= 70 else ("yellow" if r.final_score >= 45 else "dim")
                table.add_row(r.domain, r.fuzzer, r.status, dns_str, f"[{score_style}]{r.final_score}/100[/{score_style}]")

            console.print(table)
            console.print(
                f"Generated: [bold]{summary.generated_count}[/bold] | Registered: [bold]{summary.registered_count}[/bold] | "
                f"Defensive Suppressed: [green]{summary.defensive_suppressed}[/green] | Parked: [dim]{summary.parked_count}[/dim] | "
                f"Inspected: [cyan]{summary.inspected_count}[/cyan] | VLM Triaged: [magenta]{summary.vlm_triaged_count}[/magenta] | "
                f"Alerts: [red]{summary.alerts_created}[/red]"
            )
        finally:
            await close_db()

    asyncio.run(_run())


@app.command("watch-ct")
def watch_ct(
    max_events: int | None = typer.Option(None, "--max-events", help="Stop after N CT events"),
    stream_url: str | None = typer.Option(None, "--url", help="Certstream WebSocket URL"),
) -> None:
    """Stream real-time Certificate Transparency logs and hunt look-alikes for all watched brands."""

    async def _run() -> None:
        await init_db()
        try:
            async with session_scope() as session:
                brands = list((await session.execute(select(Brand))).scalars().all())
            if not brands:
                console.print("[red]No brands in database. Run `copymaster scan <domain>` or add one in the UI first.[/red]")
                return

            targets = [
                BrandWatchTarget(
                    brand_id=b.id,
                    name=b.name,
                    primary_domain=b.primary_domain,
                    keywords=tuple(b.keywords or []),
                    allowlist_domains=frozenset(b.allowlist_domains or []),
                )
                for b in brands
            ]
            matcher = BrandDomainMatcher(targets)
            pipeline = PhishHuntingPipeline()
            url = stream_url or get_settings().ct_stream_url
            console.print(f"[cyan]Listening to CT stream ({url}) for {len(targets)} brand(s)...[/cyan]")

            async for candidate in stream_certstream_matches(matcher, stream_url=url, max_events=max_events):
                console.print(f"[yellow]CT HIT[/yellow] {candidate.domain} ({candidate.fuzzer}) issuer={candidate.tls_issuer}")
                async with session_scope() as session:
                    brand = (
                        await session.execute(select(Brand).where(Brand.id == candidate.brand_id))
                    ).scalar_one()
                    cand, _, alert = await pipeline.process_candidate(session, brand, candidate)
                    if alert:
                        console.print(f"[bold red]ALERT[/bold red] {alert.title} ({cand.final_score}/100)")
        finally:
            await close_db()

    asyncio.run(_run())


@app.command("import-nrd")
def import_nrd(
    feed_file: Path = typer.Argument(..., exists=True, help="Path to daily NRD text or CSV file"),
    inspect: bool = typer.Option(True, "--inspect/--no-inspect"),
) -> None:
    """Match a Newly Registered Domain (NRD) feed against all watched brands."""

    async def _run() -> None:
        await init_db()
        try:
            async with session_scope() as session:
                brands = list((await session.execute(select(Brand))).scalars().all())
            targets = [
                BrandWatchTarget(
                    brand_id=b.id,
                    name=b.name,
                    primary_domain=b.primary_domain,
                    keywords=tuple(b.keywords or []),
                    allowlist_domains=frozenset(b.allowlist_domains or []),
                )
                for b in brands
            ]
            matcher = BrandDomainMatcher(targets)
            matches = match_nrd_file(feed_file, matcher)
            console.print(f"[cyan]Matched {len(matches)} look-alike domains from {feed_file.name}[/cyan]")

            pipeline = PhishHuntingPipeline()
            for item in matches:
                async with session_scope() as session:
                    brand = (await session.execute(select(Brand).where(Brand.id == item.brand_id))).scalar_one()
                    cand, _, _ = await pipeline.process_candidate(session, brand, item, run_inspection=inspect)
                    console.print(f"  -> {cand.domain} [{cand.status}] score={cand.final_score}/100")
        finally:
            await close_db()

    asyncio.run(_run())


@app.command()
def migrate(
    revision: str = typer.Option("head", "--revision", help="Alembic target revision (default: head)"),
) -> None:
    """Apply Alembic database migrations."""
    from alembic.config import Config

    from alembic import command

    ini_path = Path(__file__).resolve().parents[2] / "alembic.ini"
    cfg = Config(str(ini_path))
    command.upgrade(cfg, revision)
    console.print(f"[green]Database migrated cleanly to revision: {revision}[/green]")


@app.command()
def schedule(
    interval_minutes: int = typer.Option(360, "--interval", help="Rescan interval in minutes (default: 6h)"),
    once: bool = typer.Option(False, "--once", help="Run one scheduled pass immediately and exit"),
) -> None:
    """Run recurring brand rescans without Redis/ARQ (for local or single-node deployments)."""
    from copymaster.workers.tasks import cron_rescan_all_brands

    async def _run() -> None:
        await init_db()
        try:
            while True:
                console.print("[cyan]Running scheduled brand rescan pass...[/cyan]")
                outcome = await cron_rescan_all_brands({})
                console.print(f"[green]Completed pass for {outcome['brands_scanned']} brand(s).[/green]")
                if once:
                    break
                await asyncio.sleep(max(60, interval_minutes * 60))
        finally:
            await close_db()

    asyncio.run(_run())


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", "--host"),
    port: int = typer.Option(8000, "--port"),
    reload: bool = typer.Option(False, "--reload"),
) -> None:
    """Launch the FastAPI backend and HTMX/Tailwind threat-hunting dashboard."""
    import uvicorn

    uvicorn.run("copymaster.main:app", host=host, port=port, reload=reload)


if __name__ == "__main__":
    app()
