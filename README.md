# CopyMaster

**Visual & LLM-Assisted Look-Alike Domain Threat-Hunting Platform**

CopyMaster discovers, enriches, inspects, and triages phishing look-alike domains (typosquatting, IDN/Cyrillic homoglyphs, bitsquatting, and combosquatting) by wrapping battle-tested open-source primitives (**`dnstwist`**, **Certificate Transparency / Certstream**, **NRD feeds**, and **Playwright Chromium**) inside a **cost-aware 4-stage funnel**.

## Repository Structure

```text
copymaster/
├── docs/
│   ├── feasibility-and-literature-review.md      # Feasibility study, full requirements & academic/OSS literature review
│   ├── architecture-and-implementation-plan.md   # 4-stage funnel design, schemas & phased roadmap
│   └── assets/
│       └── reference_dnstwist_screenshot.jpg     # Original inspiration screenshot
├── config/
│   ├── brands.example.yaml                       # Seed brand watchlist & allowlist template
│   └── rules/
│       ├── brand_protectors.yaml                 # Defensive brand-protection sinkhole rules (MarkMonitor, CSC, etc.)
│       ├── parking_providers.yaml                # Domain parking MX/NS/HTML rules (Above, Sedo, Bodis, etc.)
│       └── dictionaries/combosquat.txt           # Combosquatting keyword dictionary
├── src/copymaster/
│   ├── core/                                     # Settings, async SQLAlchemy ORM, Pydantic v2 schemas, Local/S3 storage
│   ├── discovery/                                # dnstwist wrapper, Certstream CT matcher (Aho-Corasick + UTS #39), NRD importer
│   ├── enrichment/                               # Async DNS + wildcard suppression, RDAP, Team Cymru ASN, noise filter
│   ├── inspection/                               # SSRF-guarded Playwright Chromium renderer, pHash/dHash, DOM SimHash, baseline
│   ├── triage/                                   # Explainable risk scorer, lifecycle diffing, VLM router, takedown ZIP bundler
│   ├── alerting/                                 # Slack/generic webhooks, live WebSocket hub, STIX 2.1 bundle exporter
│   ├── workers/                                  # ARQ async Redis worker tasks
│   ├── api/                                      # FastAPI REST, WebSocket, and HTMX dashboard routes
│   ├── templates/                                # HTMX + Tailwind dark-mode threat-hunting UI
│   ├── pipeline.py                               # End-to-end 4-stage pipeline orchestrator
│   ├── main.py                                   # FastAPI entrypoint
│   └── cli.py                                    # Typer + Rich CLI (`copymaster`)
├── docker/
│   ├── Dockerfile.api                            # API & discovery/enrichment container
│   └── Dockerfile.inspector                      # Rootless Playwright Chromium sandbox worker
├── docker-compose.yml                            # Production stack (API, Inspector, CT Watcher, Postgres, Redis, MinIO, Unbound)
├── tests/                                        # Unit & full end-to-end Playwright/VLM/API integration tests
├── pyproject.toml
└── .env.example
```

## Architecture Highlights

1. **Hybrid Discovery:** Active `dnstwist` permutation fuzzing + real-time Certstream CT log matching (O(n) Aho-Corasick + Unicode UTS #39 confusable skeletons + RapidFuzz) + batch Newly Registered Domain (NRD) scanning.
2. **Noise-First Enrichment:** Async DNS resolution with per-TLD wildcard suppression, RDAP creation-date & registrar attribution, zero-key Team Cymru ASN lookups, lifecycle state-change diffing, and YAML rules suppressing brand-protection registrars (`bh.markmonitor.com`) and domain parking (`park-mx.above.com`).
3. **Sandboxed Visual & DOM Inspection:** Hardened Playwright Chromium capture with strict SSRF IP validation (blocking RFC 1918, loopback, CGNAT, and `169.254.169.254`), perceptual hashing (`pHash`/`dHash`), 64-bit DOM SimHash, favicon MurmurHash3, and password/OTP form detection.
4. **Multimodal VLM Triage & Action:** Pluggable VLM router (**Google Gemini `gemini-2.5-flash` default**, plus OpenAI, local Ollama/Qwen2.5-VL, and offline heuristic fallback) enforcing strict Pydantic verdicts, plus side-by-side visual comparison in the HTMX/Tailwind dashboard, Slack/Webhook alerts, STIX 2.1 export, and one-click takedown evidence ZIP bundles.

## Documentation

- [Feasibility Study, Requirement Analysis & Literature Review](./docs/feasibility-and-literature-review.md)
- [Architecture & Implementation Plan](./docs/architecture-and-implementation-plan.md)

## Quick Start (Local Development)

```powershell
# 1. Create virtual environment (Python 3.11 / 3.12)
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Install CopyMaster + dev dependencies + Playwright Chromium
pip install -e ".[dev]"
playwright install chromium

# 3. Configure environment (set COPYMASTER_GEMINI_API_KEY for live Gemini 2.5 Flash triage)
copy .env.example .env

# 4. Run database migrations (Alembic)
copymaster migrate

# 5. Run an active look-alike scan via CLI
copymaster scan paypal.com --max 80

# 6. Launch the FastAPI + HTMX/Tailwind Threat-Hunting Dashboard
copymaster serve
# Open http://127.0.0.1:8000
# Enable auth via COPYMASTER_AUTH_ENABLED=true in .env (API key + /login session cookie)
```

## Scheduled Scans & CI

- **Local recurring scans:** `copymaster schedule --interval 360` (or `--once` for cron/Task Scheduler).
- **Production ARQ cron jobs:** Automatically scheduled in `WorkerSettings.cron_jobs` (`cron_rescan_all_brands` daily and `cron_refresh_stale_baselines` weekly).
- **CI:** GitHub Actions ([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs `ruff check`, Alembic `upgrade`/`downgrade`/`upgrade` verification, `pytest --cov`, and `docker compose config` validation on every push and PR.

## Production Stack (Docker Compose)

```bash
cp .env.example .env
# Edit .env with COPYMASTER_GEMINI_API_KEY and optional Slack/Webhook URLs
docker compose up --build
```

## Verification & Testing

```powershell
pytest -v
ruff check src tests
```
