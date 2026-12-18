# Implementation Plan: CopyMaster (Python Visual & LLM-Assisted Threat-Hunting Platform)

## 1. Goal & Design Philosophy

Build **CopyMaster**, a modular Python threat-hunting platform that discovers, inspects, and triages look-alike phishing domains by **wrapping proven open-source primitives** (`dnstwist`, CT log streaming, Playwright, RDAP/DNS) inside a **cost-aware 4-stage funnel**.

Instead of running expensive headless browsers and Vision-Language Models (VLMs) on every generated permutation, the pipeline aggressively filters noise upfront (wildcard DNS, brand-protection registrars like MarkMonitor, parked domains) so only the top ~1–5% active, suspicious domains trigger sandboxed visual rendering and VLM triage.

- **Target Project Directory:** `C:\Users\rajde\.gemini\antigravity\scratch\copymaster` *(recommended to set as active workspace once scaffolded)*
- **Dual Runtime Mode:**
  - **Local Dev Mode:** Runs directly on Windows/Linux with SQLite (`aiosqlite`), local filesystem artifact store, and in-process async workers—zero external infra needed to test end-to-end.
  - **Production Mode:** Full `docker-compose.yml` stack with PostgreSQL, Redis + ARQ workers, MinIO object storage, local Unbound DNS cache, and isolated rootless Playwright browser workers.

---

## 2. System Architecture & 4-Stage Funnel

```mermaid
flowchart TD
    subgraph S1["Stage 1: Hybrid Discovery (Wrapped Engines)"]
        A1["dnstwist Wrapper\n(Scheduled Active Fuzzing)"] --> Q1[("Candidate Queue\nRedis / ARQ")]
        A2["CT Log Consumer\n(Certstream + Aho-Corasick + UTS #39)"] --> Q1
        A3["Batch NRD Importer\n(ICANN CZDS / CSV Feeds)"] --> Q1
    end

    subgraph S2["Stage 2: Fast Infra Enrichment & Noise Filter"]
        Q1 --> B1["Async DNS Pool\n(aiodns + Wildcard Filter)"]
        B1 --> B2["RDAP / WHOIS + ASN / GeoIP"]
        B2 --> B3["Benign & Parking Classifier\n(Allowlists, MarkMonitor, Sedo/Above)"]
        B3 --> B4["Deterministic Pre-Scorer\n& Lifecycle State Diff"]
    end

    subgraph S3["Stage 3: Sandboxed Visual & DOM Inspection"]
        B4 -->|"Pre-Score >= Threshold\nor Lifecycle Change"| C1["Isolated Playwright Worker\n(Rootless Container + SSRF Block)"]
        C1 --> C2["Artifact Capture\n(Screenshot, DOM, Redirects, TLS, Favicon)"]
        C2 --> C3["Local Similarity Engine\n(pHash/dHash, DOM SimHash/TLSH, Form Heuristics)"]
    end

    subgraph S4["Stage 4: Pluggable VLM Triage & Action"]
        C3 -->|"Active Content or High Pre-Score"| D1["Multimodal VLM Triage\n(Gemini / OpenAI / Local Ollama)"]
        D1 --> D2["Composite Risk Score (0-100)\n+ Structured Verdict (Pydantic)"]
        D2 --> DB[("PostgreSQL / SQLite\n+ MinIO / Local Store")]
        D2 --> OUT["Dashboard UI • Slack/Webhook Alerts\nSTIX 2.1 • Takedown Evidence ZIP"]
    end
```

---

## 3. Proposed Repository Structure

```text
copymaster/
├── pyproject.toml                  # uv / pip dependencies, ruff, pytest config
├── docker-compose.yml              # Prod stack: API, workers, Playwright sandbox, Postgres, Redis, MinIO, Unbound
├── .env.example                    # API keys (Gemini/OpenAI/Ollama), DB/Redis URLs, thresholds
├── config/
│   ├── rules/
│   │   ├── brand_protectors.yaml   # MarkMonitor, CSC, SafeNames, NetNames signatures
│   │   ├── parking_providers.yaml  # Above, Sedo, Bodis, Dan, HugeDomains MX/IP/HTML rules
│   │   └── dictionaries/           # Combosquatting keywords (login, verify, billing, sso)
│   └── brands.example.yaml         # Seed brand watchlist & allowlist template
├── src/copymaster/
│   ├── main.py                     # FastAPI app entrypoint
│   ├── cli.py                      # Typer CLI (scan, watch-ct, inspect, export, serve)
│   ├── core/
│   │   ├── config.py               # Pydantic Settings
│   │   ├── database.py             # Async SQLAlchemy 2.0 engine (Postgres + SQLite)
│   │   ├── models.py               # Brand, CandidateDomain, DomainSnapshot, Inspection, Alert
│   │   ├── schemas.py              # Pydantic v2 API + VLM verdict schemas
│   │   └── storage.py              # Local FS & S3/MinIO screenshot/HAR storage abstraction
│   ├── discovery/
│   │   ├── dnstwist_wrapper.py     # Wraps dnstwist Fuzzer + dictionary/TLD permutations
│   │   ├── ct_stream.py            # Certstream / CT log async consumer + Aho-Corasick + UTS #39 skeleton
│   │   └── nrd_importer.py         # Daily NRD CSV/zone-diff batch matcher
│   ├── enrichment/
│   │   ├── dns_resolver.py         # Async DNS (A/AAAA/MX/NS/TXT/SOA) + wildcard detection
│   │   ├── rdap_client.py          # Async RDAP bootstrap client + WHOIS fallback
│   │   ├── asn_geo.py              # Team Cymru DNS ASN / MaxMind GeoLite2 lookup
│   │   └── noise_filter.py         # Allowlist, brand-protector, and domain-parking classifier
│   ├── inspection/
│   │   ├── browser.py              # Hardened Playwright renderer + SSRF IP validator
│   │   ├── similarity.py           # pHash/dHash, favicon MurmurHash3, DOM similarity, login form detector
│   │   └── baseline.py             # Captures & stores legitimate brand reference screenshots/DOM
│   ├── triage/
│   │   ├── scoring.py              # Explainable deterministic + composite 0–100 risk engine & lifecycle diff
│   │   ├── prompts.py              # PhishLLM-inspired multimodal system & user prompts
│   │   ├── vlm_router.py           # Pluggable VLM adapter (Gemini, OpenAI, Ollama/vLLM)
│   │   └── evidence.py             # Takedown evidence ZIP bundler (PNG, headers, TLS, DNS, RDAP, report)
│   ├── workers/
│   │   └── tasks.py                # ARQ async background tasks + local fallback runner
│   ├── alerting/
│   │   ├── webhooks.py             # Slack, Discord, generic JSON webhooks
│   │   └── stix_export.py          # STIX 2.1 indicator bundle generator
│   └── api/
│       ├── routes_brands.py        # CRUD brands, allowlists, baseline capture
│       ├── routes_domains.py       # Search, lifecycle history, manual re-scan, verdict override
│       ├── routes_alerts.py        # Alert feed, WebSocket live updates, evidence download
│       └── routes_ui.py            # Dashboard routes (or API backing SPA)
├── frontend/                       # Interactive Threat-Hunting UI (choice confirmed with user)
├── docker/
│   ├── Dockerfile.api              # API + discovery/enrichment worker
│   └── Dockerfile.inspector        # Rootless Playwright Chromium sandbox container
└── tests/
    ├── unit/                       # Noise filter, UTS #39 confusables, scoring, SSRF guard, VLM parser
    └── integration/                # Mocked DNS/RDAP/HTTP/VLM full pipeline test
```

---

## 4. Key Component Specifications

### 4.1 Discovery Layer (Wrapping Existing Tools)
- **`dnstwist` Wrapper (`dnstwist_wrapper.py`):** Imports `dnstwist.Fuzzer` directly (with graceful CLI fallback) to generate all standard mutations (homoglyph, cyrillic, bitsquatting, addition, hyphenation, transposition, dictionary combosquatting) without re-implementing permutation tables. Tags every domain with `source="dnstwist"` and its `fuzzer` type.
- **CT Log Stream (`ct_stream.py`):** Connects to Certstream (or self-hosted `certstream-server-go`), normalizes incoming SANs via Unicode UTS #39 confusable skeleton mapping, runs an O(n) **Aho-Corasick** multi-keyword pre-filter, and scores near-matches using `rapidfuzz` to catch real-time combosquatting (e.g., `paypal-verify-billing-2026.com`).

### 4.2 Enrichment & Noise Suppression
- **Wildcard DNS Suppression:** Probes 2 random UUID subdomains per TLD/zone before scanning; filters out domains matching wildcard `A`/`AAAA` answers.
- **Benign & Parking Signatures (`config/rules/`):** Immediately tags domains matching known brand-protection sinkholes (e.g., `bh.markmonitor.com`, `cscdns.net`) or parking networks (e.g., `park-mx.above.com`, `sedoparking.com`) as `benign_defensive` or `parked`, reducing false-positive volume by 75–90%.
- **Lifecycle Diffing:** Every re-scan compares the new snapshot against the stored `DomainSnapshot`. A previously parked or dormant domain that suddenly adds an active `A` record, fresh Let's Encrypt certificate, or live `MX` record triggers an automatic high-priority re-inspection.

### 4.3 Sandboxed Visual & DOM Inspector
- **SSRF & Network Hardening:** Before Playwright navigates to any URL (and on every HTTP redirect), the resolved IP is validated against `ipaddress` rules blocking loopback (`127.0.0.0/8`), RFC 1918 private ranges, CGNAT, and cloud metadata (`169.254.169.254`).
- **Ephemeral Context:** Each inspection uses a fresh browser context with strict 15s navigation timeouts, disabled downloads, and isolated `/tmp`.
- **Visual & Structural Signals:** Compares the candidate's viewport PNG and DOM against the watched brand's stored baseline using `imagehash` (`pHash`/`dHash`), favicon MurmurHash3, DOM structural similarity, and credential-form heuristics (`<input type="password">`, OTP inputs, off-domain form `action` targets).

### 4.4 Multimodal VLM Triage (PhishLLM-Inspired)
- Triggered only when a domain is live and crosses the configurable pre-score threshold (or has a suspicious lifecycle transition).
- Sends the **viewport screenshot + sanitized DOM summary + infra context** to a pluggable VLM backend (`gemini`, `openai`, or local `ollama`), enforcing a strict Pydantic schema:
  ```python
  class TriageVerdict(BaseModel):
      verdict: Literal["benign", "parked", "suspicious", "likely_phishing", "confirmed_phishing"]
      impersonated_brand: str | None
      credential_harvesting_intent: bool
      visual_impersonation_detected: bool
      confidence: float  # 0.0 - 1.0
      reasoning: list[str]
      recommended_action: Literal["ignore", "monitor", "block_ioc", "initiate_takedown"]
  ```

---

## 5. Phased Implementation Roadmap

### Phase 1: Core Foundation, `dnstwist` Wrapper & Enrichment Engine
- Scaffold project with `pyproject.toml`, Pydantic config, async SQLAlchemy models (SQLite + Postgres), and Typer CLI.
- Implement `dnstwist_wrapper.py`, `dns_resolver.py` (with wildcard suppression), `rdap_client.py`, `asn_geo.py`, YAML-based `noise_filter.py`, and deterministic pre-scorer.
- **Verification:** Unit tests for noise filtering & scoring + live CLI dry-run (`copymaster scan example.com`) showing categorized hits (defensive vs. parked vs. suspicious).

### Phase 2: Passive Discovery (CT Logs & NRDs) & Lifecycle State Tracking
- Implement `ct_stream.py` (Aho-Corasick + UTS #39 confusable skeleton + `rapidfuzz`) and `nrd_importer.py`.
- Implement `DomainSnapshot` lifecycle diffing and ARQ async worker tasks (with an in-process local runner fallback).
- **Verification:** Replay synthetic CT log events (homoglyphs, combosquatting, benign collisions) and verify deduplication + lifecycle state-change triggers.

### Phase 3: Sandboxed Playwright Inspector, Visual Similarity & VLM Triage
- Implement brand baseline capture (`baseline.py`), SSRF-hardened Playwright worker (`browser.py`), `similarity.py` (`pHash`/`dHash`, favicon hash, DOM similarity, login form detector), pluggable `vlm_router.py` (Gemini, OpenAI, Ollama), and takedown `evidence.py` ZIP exporter.
- Add `docker/Dockerfile.inspector` and `docker-compose.yml`.
- **Verification:** Automated integration test against a local mock phishing HTML page vs. a mock brand baseline verifying screenshot capture, SSRF blocklist enforcement, perceptual similarity scoring, mocked + live VLM structured output parsing, and evidence ZIP creation.

### Phase 4: FastAPI Backend, Interactive Threat-Hunting UI & Alerting
- Build REST API endpoints (`brands`, `domains`, `alerts`, `evidence`), WebSocket live alert stream, Slack/Discord/Webhook & STIX 2.1 exporters.
- Build the web dashboard featuring: Brand Watchlist Manager, Live Alert Queue with risk badges, Side-by-Side Screenshot Diff (Candidate vs. Legitimate Brand), Infrastructure/Lifecycle Timeline, VLM Reasoning Card, and One-Click Takedown Evidence Download.
- **Verification:** End-to-end API + UI smoke tests and full `pytest` suite passing.

---

## 6. Verification Plan

1. **Automated Unit & Integration Tests (`pytest`):**
   - Permutation wrapping & Punycode/UTS #39 confusable normalization accuracy
   - Wildcard DNS suppression and MarkMonitor/parking noise filter classification
   - SSRF guard blocking `127.0.0.1`, `169.254.169.254`, and private CIDR redirects
   - Lifecycle state-change escalation (dormant → active TLS + MX)
   - Local mock phishing server rendered via Playwright → perceptual hash + password-form detection → VLM structured JSON validation → evidence ZIP verification
2. **End-to-End Local Demo:**
   - Run `copymaster scan` + start dashboard locally to inspect real DNS/RDAP enrichment, visual comparison against a safe local test target, and VLM triage output.
