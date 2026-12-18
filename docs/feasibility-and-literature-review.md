# Look-Alike Domain Phishing Hunter: Feasibility Study, Requirement Analysis & Literature Review

![Uploaded Screenshot Reference](./assets/reference_dnstwist_screenshot.jpg)

## 1. Context: What Is Actually Shown in the Screenshot?

The video screenshot depicts **`dnstwist`**—a well-known, mature open-source Python tool (by Marcin Ulikowski / `elceef`)—executing:

```bash
dnstwist --registered paypal.com
```

It generated **1,369 domain permutations** of `paypal.com` across multiple mutation categories (`cyrillic`, `homoglyph`, `addition`, `hyphenation`, `bitsquatting`) and identified **204 registered domains** along with their DNS `A` and `MX` records.

> [!IMPORTANT]
> **Critical Observation from the Screenshot Itself (Why Naive Scanners Produce High Noise):**
> Look closely at the `MX` column in the screenshot:
> - `bh.markmonitor.com` (on `paipal.com` and a `homoglyph` variant) is **MarkMonitor's brand-protection blackhole**—meaning PayPal itself defensively owns those domains.
> - `park-mx.above.com` (on `payp-al.com`) is a **domain parking** provider, not necessarily active credential-harvesting infrastructure.
> - Only a subset of registered look-alikes are actually weaponized phishing sites (e.g., suspicious hosts with active mail senders like `mxa.mailgun.org`, fresh TLS certs, or cloned login pages).
>
> **Takeaway:** Finding *registered look-alikes* is easy; distinguishing **active phishing threats** from defensive registrations, domain parking, and coincidental legitimate businesses is the actual engineering challenge.

---

## 2. Feasibility Analysis

Building a phishing look-alike hunter is **highly feasible technically**, but complexity and operational cost scale dramatically depending on which tier you aim to build.

### 2.1 Tiered Feasibility Matrix

| Tier | Scope | Technical Feasibility | Est. Solo Effort | Operational Cost | Real-World Value |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Tier 1: CLI Permutation Scanner (MVP)** | Recreate what is shown in the screenshot: string fuzzing (homoglyphs, typos, bitsquatting) + async DNS (`A`/`AAAA`/`MX`/`NS`) + Punycode (`IDNA`) encoding. | **Very High** (straightforward algorithms & standard libraries) | **1–3 days** | \$0 (runs locally) | High for learning/portfolio; redundant in production (`dnstwist` already exists). |
| **Tier 2: Continuous Threat-Hunting Pipeline** | Adds Certificate Transparency (CT) log streaming, Newly Registered Domain (NRD) feeds, RDAP/WHOIS enrichment, combosquatting, defensive-domain filtering, risk scoring, and webhook/Slack alerts. | **High** (well-documented public feeds & APIs) | **2–4 weeks** | \$10–\$50/mo (VPS + DB + optional proxy/DNS) | Strong practical value for startups, SOC analysts, and brand monitoring. |
| **Tier 3: Production Anti-Phishing Platform** | Adds sandboxed headless browser rendering, visual logo/screenshot matching (pHash / Phishpedia-style CV), LLM/VLM intent classification, evasion bypass (residential proxies / cloaking resistance), and takedown workflows. | **Moderate–Challenging** (adversarial evasion, high compute, legal ops) | **3–6+ months** (team recommended) | \$300–\$2,000+/mo (GPUs, headless workers, proxies, threat feeds) | Commercial-grade defense; directly competes with SaaS vendors. |

### 2.2 Key Technical, Operational & Legal Risks

1. **False Positives & Alert Fatigue (High Impact):**
   - Permutation engines only check *registration*, not *malicious intent*. Without filtering out defensive registrations (e.g., MarkMonitor, CSC Corporate Domains), parked pages, and coincidental short-word collisions (e.g., `paypad.com`), 70–90% of alerts are noise.
2. **Combinatorial Explosion & Missing Combosquatting:**
   - Pure permutation fuzzing scales well for typosquatting (~1,000–5,000 variants), but research (Kintis et al., CCS 2017) proves **combosquatting** (`paypal-verify-account-2026.com`) is ~100x more prevalent in real attacks. You cannot brute-force all combosquatting strings via DNS; you *must* ingest passive streams like **Certificate Transparency (CT) logs** or **Daily NRD zone files**.
3. **DNS Rate Limiting & Wildcard Responses:**
   - Firing thousands of concurrent queries at public resolvers (`8.8.8.8`, `1.1.1.1`) triggers throttling. Some TLDs also return wildcard DNS records for unregistered domains, causing 100% false-positive hits unless explicitly detected and filtered.
4. **Active Inspection Hazards (Security & Evasion):**
   - Fetching live phishing sites exposes your crawler to drive-by exploits, SSRF, and IP bans. Modern phishing kits use **cloaking** (blocking cloud/datacenter IPs, serving benign pages to headless Chromium, or gating behind Cloudflare Turnstile/reCAPTCHA).
5. **WHOIS/RDAP Throttling & GDPR Redaction:**
   - Post-GDPR, registrant PII is largely redacted in WHOIS/RDAP. Attribution must rely on **creation date, registrar, ASN, NS/MX infrastructure overlap, and TLS SANs**, not registrant emails.
6. **Legal & Ethical Boundaries:**
   - Passive DNS, CT logs, RDAP, and read-only HTTP `GET` requests are legal for defensive monitoring. Do **not** perform active vulnerability scanning, credential submission, or unauthorized takedown interference against third-party domains.

### 2.3 Build vs. Extend Verdict

- **If building for a portfolio, capstone, or learning:** Build Tier 1 + Tier 2 from scratch (e.g., in Python, Go, or Rust) to master DNS internals, Unicode/Punycode (RFC 5890), async concurrency, CT log streaming, and risk-scoring pipelines.
- **If building for real organizational defense:** Do **not** rewrite `dnstwist`'s fuzzer from scratch. Wrap `dnstwist` or `twistrs` alongside a CT-log/NRD ingestion stream and invest your engineering effort in **deduplication, benign-infrastructure allowlisting, visual/LLM verification, and automated alerting**.

---

## 3. Complete Requirement Analysis

### 3.1 Target Stakeholders & Use Cases

- **SOC Analysts / Threat Hunters:** Investigate newly registered brand look-alikes, pivot on shared IPs/MX/NS infrastructure, and feed indicators (IOCs) into SIEM/SOAR tools.
- **Brand Protection / Security Engineers:** Maintain continuous watchlists for corporate domains, track domain lifecycle changes (registered → TLS issued → login page live → MX active), and gather evidence bundles for registrar takedowns.
- **Individual Developers / Researchers:** Run ad-hoc scans via CLI or API to audit exposure for a specific domain.

### 3.2 Functional Requirements

#### FR-1: Target & Watchlist Management
- **FR-1.1:** Accept one or more seed domains (e.g., `paypal.com`), brand keywords (e.g., `paypal`, `venmo`), and approved legitimate domains/ASNs/MX patterns (allowlist) to suppress defensive registrations and owned subsidiaries.
- **FR-1.2:** Support custom dictionary files for combosquatting prefixes/suffixes (e.g., `login`, `secure`, `verify`, `support`, `billing`, `sso`).
- **FR-1.3:** Support configurable TLD watchlists (e.g., `.com`, `.net`, `.org`, `.co`, `.io`, `.xyz`, `.top`, `.vip`, ccTLDs).

#### FR-2: Domain Permutation & Fuzzing Engine
- **FR-2.1:** Implement deterministic domain fuzzing algorithms covering:
  - *Typographical:* Omission, insertion, repetition, transposition, adjacent-key replacement (QWERTY/AZERTY/QWERTZ), vowel swap, hyphenation, subdomain dot-insertion (`pay.pal.com`).
  - *Visual / Unicode:* IDN homoglyphs (Cyrillic, Greek, Latin Extended, Armenian confusables per Unicode UTS #39) with strict **IDNA2008 / Punycode (`xn--...`)** conversion.
  - *Hardware / Phonetic:* Bitsquatting (single-bit ASCII flips) and soundsquatting/homophones.
  - *Lexical / TLD:* Dictionary combosquatting and TLD swapping.
- **FR-2.2:** Tag every generated candidate with its mutation strategy and normalized Unicode + Punycode representations.

#### FR-3: Proactive Passive Discovery (Beyond Brute-Force)
- **FR-3.1:** Ingest real-time **Certificate Transparency (CT)** logs (via direct CT log polling or Certstream-compatible feeds) and match Subject Alternative Names (SANs) against brand keywords using fuzzy string distance (Levenshtein / Damerau-Levenshtein / Jaro-Winkler) and confusable-skeleton normalization (UTS #39 `skeleton()`).
- **FR-3.2:** Support batch ingestion of **Newly Registered Domains (NRDs)** (e.g., ICANN CZDS zone file diffs or daily NRD feeds) to catch combosquatting domains that lack TLS certificates.

#### FR-4: DNS, Network & Mail Infrastructure Resolution
- **FR-4.1:** Perform high-concurrency asynchronous DNS lookups for `A`, `AAAA`, `CNAME`, `NS`, `MX`, `TXT` (SPF/DMARC), and `SOA` records.
- **FR-4.2:** Detect and suppress wildcard DNS responses per TLD/nameserver by probing random non-existent subdomains before scanning.
- **FR-4.3:** Enrich resolved IPs with **ASN, hosting provider, and GeoIP** metadata (e.g., MaxMind GeoLite2 / BGP tables).
- **FR-4.4:** Flag **email-phishing readiness** (presence of `MX` records + valid `SPF`/`DMARC` records on non-allowlisted look-alikes, indicating capability to send/receive spoofed corporate emails).

#### FR-5: Registration & Ownership Attribution
- **FR-5.1:** Query **RDAP** (primary, JSON-based) with WHOIS fallback to collect registrar, domain creation date, last updated date, and expiry date.
- **FR-5.2:** Classify known benign/low-risk infrastructure automatically using signature rules (e.g., brand-protection registrars like MarkMonitor/CSC, known parking IPs/MX records like Sedo/Bodis/Above.com).

#### FR-6: Active Web, Visual & Semantic Inspection (Sandboxed)
- **FR-6.1:** Fetch HTTP/HTTPS responses (tracking redirect chains, final URL, HTTP status, TLS issuer/CN/SANs, server headers, and page title).
- **FR-6.2:** Render live pages inside an isolated headless browser (e.g., Playwright/Chromium in ephemeral containers) to capture DOM HTML, full-page screenshots, and favicon hashes (MurmurHash3 / perceptual hash).
- **FR-6.3:** Compute content similarity against the legitimate brand site:
  - *Structural:* Fuzzy HTML/DOM hashing (`ssdeep` / `TLSH`).
  - *Visual:* Perceptual hashing (`pHash` / `dHash`) and optional CV logo/brand detection (Phishpedia/CLIP-style embeddings).
  - *Intent:* Detect credential-harvesting indicators (`<input type="password">`, OTP fields, brand mentions in `<title>`/`<h1>`, or optional LLM/VLM classification).

#### FR-7: Risk Scoring, State Tracking & Deduplication
- **FR-7.1:** Compute an explainable composite **Risk Score (0–100)** with per-signal weights (e.g., newly registered < 14 days, fresh Let's Encrypt cert, active login form, high visual similarity, live MX record, bulletproof/high-risk ASN, homoglyph match).
- **FR-7.2:** Persist historical state per domain to detect **lifecycle transitions** (e.g., a parked domain suddenly adding an `A` record + SSL cert + login form = high-priority escalation).

#### FR-8: Reporting, Alerting & Integrations
- **FR-8.1:** CLI output (human-readable table + color coding) and structured exports (`JSON`, `CSV`, `STIX 2.1`).
- **FR-8.2:** Real-time alerting via Webhooks, Slack/Teams/Discord, Email, or SIEM ingestion (Splunk/Elastic/Sentinel).
- **FR-8.3:** Evidence bundle export (screenshot + HTTP headers + TLS cert + DNS + RDAP snapshot + timestamp) suitable for registrar/host abuse takedown requests.

### 3.3 Non-Functional Requirements

| Category | Requirement | Target Metric / Implementation Standard |
| :--- | :--- | :--- |
| **Performance** | High-throughput async DNS resolution | Resolve >= 1,500–5,000 permutations in < 10–15 seconds using async I/O (`asyncio`/`aiodns`, Go goroutines, or Rust `tokio`/`hickory-dns`). |
| **Scalability** | Real-time CT log ingestion without backpressure | Sustain 100–300+ certificates/sec using an in-memory Aho-Corasick / Trie pre-filter before running fuzzy distance or confusable matching. |
| **Accuracy** | Minimize SOC alert fatigue | >= 85–90% reduction in raw noise via allowlisting, wildcard DNS filtering, parking detection, and multi-signal risk scoring. |
| **Security & Isolation** | Zero compromise when inspecting malicious sites | Headless browsers **must** run in rootless, network-egress-restricted containers (blocking RFC 1918 / cloud metadata `169.254.169.254` to prevent SSRF), with strict navigation timeouts (10–15s) and ephemeral filesystems. |
| **Resilience** | Handle upstream API/resolver throttling gracefully | Token-bucket rate limiters per DNS resolver and RDAP endpoint, exponential backoff with jitter, and resolver pool rotation. |
| **Observability** | Auditability and health tracking | Structured JSON logs, Prometheus metrics (DNS QPS, CT lag, crawler timeouts, alert precision), and dead-letter queues for failed inspections. |
| **Maintainability** | Modular, testable pipeline | Clean separation of discovery, enrichment, inspection, scoring, and notification plugins; reproducible Docker Compose deployment. |

### 3.4 Recommended System Architecture

```mermaid
flowchart TD
    subgraph Discovery["1. Discovery Layer"]
        A["Target Config & Allowlists"] --> B["Permutation Engine\n(Typos, Homoglyphs, Bitsquat)"]
        C["CT Log Stream\n(Certstream / Direct CT)"] --> D["Fast Pre-Filter\n(Aho-Corasick + UTS #39 Skeleton)"]
        E["Daily NRD / Zone Feeds\n(ICANN CZDS)"] --> D
    end

    subgraph Enrichment["2. Infrastructure Enrichment"]
        B --> F["Async DNS Resolver Pool\n(A, AAAA, MX, NS, TXT + Wildcard Filter)"]
        D --> F
        F --> G["RDAP / WHOIS + GeoIP / ASN\n& Parking / Brand-Protector Filter"]
    end

    subgraph Inspection["3. Sandboxed Content Inspection"]
        G -->|"Active HTTP/S or High Priority"| H["Ephemeral Headless Browser\n(Playwright in Isolated Container)"]
        H --> I["Signal Extractors\n(TLS, DOM/TLSH, pHash, Password Forms, VLM/LLM)"]
    end

    subgraph Decision["4. Scoring, State & Action"]
        G --> J["Explainable Risk Engine\n(0-100 Score + Lifecycle Diff)"]
        I --> J
        J <--> K[("State Store\nPostgreSQL + Object Storage")]
        J -->|"Score >= Threshold or State Change"| L["Outputs & Integrations\nCLI / Dashboard / Slack / SIEM / Takedown Bundle"]
    end
```

### 3.5 Suggested Technology Stack

- **Core Engine:** **Python** (fastest path for ML/CV/Playwright/TLSH/pHash ecosystem; `aiodns`, `dnspython`, `idna`, `confusable_homoglyphs`, `Playwright`) **OR** **Go / Rust** for ultra-fast DNS/CT ingestion paired with Python workers for visual/AI inspection.
- **Data Storage:** **PostgreSQL** (domain state, history, DNS/RDAP snapshots, JSONB evidence) + **Redis / NATS** (task queues & deduplication cache) + **S3 / MinIO** (screenshots and HAR captures).
- **DNS Resolution:** Local caching recursive resolver (**Unbound** or **Knot Resolver**) rather than hitting public Google/Cloudflare rate limits.

---

## 4. Literature Review: Academic Research & Existing Projects

### 4.1 Academic Literature Review

Academic research on look-alike domain hunting and phishing detection has evolved across **four distinct waves**:

#### Wave 1: Foundational Squatting Taxonomies (2002–2018)
1. **Gabrilovich & Gontmakher (2002)** — *"The Homograph Attack"*, *Communications of the ACM*.
   - **Contribution:** First formalized IDN homograph/script-spoofing attacks using visually identical glyphs across Latin, Cyrillic, and Greek scripts. Established the theoretical foundation for Unicode confusable defenses and browser Punycode policies.
2. **Dinaburg (2011)** — *"Bitsquatting: DNS Hijacking without Exploitation"*, *Black Hat USA / DEF CON 19*.
   - **Contribution:** Demonstrated that single-bit hardware memory errors (RAM/cache bit flips) cause real-world clients to query bit-flipped domain names, spawning the `bitsquatting` permutation class visible in the user's screenshot (`paipal.com`, `paypad.com`).
3. **Szurdi et al. (2014)** — *"The Long 'Taile' of Typosquatting Domain Names"*, *USENIX Security Symposium*.
   - **Contribution:** Large-scale empirical measurement of `.com` zone files proving typosquatting is not restricted to top-10k websites ("the long tail") and quantifying monetization via parking, ad-ware, and credential theft.
4. **Nikiforakis et al. (2015)** — *"The Landscape of Domain Name Typosquatting: Techniques and Countermeasures"*, *Computers & Security / NDSS follow-up*.
   - **Contribution:** Systematized typo-generation models (including **soundsquatting** / phonetic homophones) and evaluated browser/DNS-level countermeasures.
5. **Kintis et al. (2017)** — *"Hiding in Plain Sight: A Longitudinal Study of Combosquatting Abuse"*, *ACM CCS*.
   - **Contribution:** Landmark longitudinal study proving **combosquatting** (combining brand trademarks with extra keywords, e.g., `paypal-support-login.com`) is roughly **100x more prevalent** than classic typosquatting and disproportionately used in targeted phishing and APT campaigns. *Key implication for system design:* Pure permutation scanners like `dnstwist` alone miss the majority of modern phishing domains unless supplemented with CT/NRD monitoring.
6. **Liu et al. (2018)** — *"A Reexamination of Internationalized Domain Names: The Good, the Bad and the Ugly"*, *IEEE/IFIP DSN*.
   - **Contribution:** Audited global IDN deployments and browser/registry defenses, revealing major inconsistencies between browser Punycode protections and non-browser clients (email clients, mobile apps, messaging tools) where homograph attacks still succeed.

#### Wave 2: Proactive Infrastructure & Certificate Transparency Monitoring (2018–2021)
- Researchers and practitioners recognized that widespread free HTTPS (Let's Encrypt) turned **Certificate Transparency (CT) logs** (RFC 6962) into a real-time global firehose of newly weaponized phishing domains.
- Combined with **Passive DNS (pDNS)** and zone-file tracking, CT log monitoring shifted detection from *reactive blocklists* (after victims are phished) to *pre-deployment / zero-day hunting*—often flagging domains minutes after TLS issuance.

#### Wave 3: Reference-Based Visual & Intent-Driven Deep Learning (2021–2023)
1. **Lin et al. (2021)** — **Phishpedia**, *"Phishpedia: A Hybrid Deep Learning Based Approach to Visually Identify Phishing Webpages"*, *USENIX Security*.
   - **Contribution:** Combines an object detector (Faster R-CNN) to locate brand logos in webpage screenshots with a Siamese neural network to match them against a legitimate brand reference list, then checks for domain-brand inconsistency. Crucially, it requires **no phishing training data**, solving concept drift.
2. **Liu et al. (2022)** — **PhishIntention**, *"Inferring Phishing Intention via Webpage Appearance and Dynamics: A Deep Vision Based Approach"*, *USENIX Security*.
   - **Contribution:** Extends Phishpedia by modeling *dynamic interaction* and *credential-taking intention* (clicking through benign landing pages to uncover hidden login forms), drastically cutting false positives on legitimate pages that display third-party logos (e.g., "Pay with PayPal" badges).
3. **Robustness Evaluations (2024–2025)** — *"Evaluating the Effectiveness and Robustness of Visual Similarity-based Phishing Detection Models"*.
   - **Contribution:** Large-scale (~450k sample) benchmarks showing visual detectors remain vulnerable to adversarial logo perturbations, logo-less text-only phishing kits, and browser-cloaking techniques.

#### Wave 4: Multimodal Knowledge Graphs & LLM/VLM Phishing Hunters (2024–2025)
1. **Li et al. (2024)** — **KnowPhish**, *USENIX Security 2024*.
   - **Contribution:** Eliminates the bottleneck of manually curating small brand reference databases (~200–300 brands in Phishpedia) by automatically constructing a multimodal knowledge base of ~20,000 brands and pairing visual detectors with LLM-based text brand extraction—catching logo-less phishing pages.
2. **Lee et al. (2024)** — **PhishLLM**, *USENIX Security 2024*.
   - **Contribution:** Demonstrates that LLMs/VLMs can act as **reference-free** brand-impersonation detectors by inferring target brand and credential-harvesting intent directly from webpage content/screenshots, grounded with search-engine verification to mitigate hallucinations.
3. **Chiba et al. (2024)** — **DomainLynx**, *"Leveraging Large Language Models for Enhanced Domain Squatting Detection"*.
   - **Contribution:** Applies LLMs to detect nuanced multi-vector domain squatting (typo, combo, and homograph) where rigid lexical rules and edit-distance thresholds struggle with high false positives.

---

### 4.2 Review of Existing Open-Source & Industry Projects

| Project / Platform | Language / Type | Primary Mechanism | Key Strengths | Key Limitations |
| :--- | :--- | :--- | :--- | :--- |
| **`dnstwist`** *(shown in screenshot)* | Python (CLI / Lib) | Active permutation fuzzing + DNS + optional `ssdeep`/`TLSH`/`pHash` | Industry standard; rich fuzzers (homoglyph, bitsquat, dictionary); lightweight; JSON/CSV export. | Point-in-time snapshot; high false positives (defensive/parked domains); limited combosquatting reach. |
| **`URLcrazy`** | Ruby (CLI) | Active permutation fuzzing + keyboard layouts + DNS/WHOIS | Classic, simple keyboard-layout typo generation (QWERTY/AZERTY/etc.). | Older architecture; slower; lacks visual inspection, CT logs, and risk scoring. |
| **`twistrs`** | Rust (Lib / CLI) | High-speed permutation generation + async DNS | Blazingly fast, memory-safe library ideal for embedding inside larger Rust pipelines. | Lower-level building block; requires building enrichment/UI/scoring around it. |
| **`dnsmorph`** | Go (CLI) | Concurrent domain permutation + DNS | Fast Go binary; easy deployment with zero runtime dependencies. | Narrower inspection capabilities (no headless browser or visual/HTML hashing). |
| **`DNSRazzle`** (OWASP) | Python | Permutation fuzzing + Selenium screenshots + perceptual hashing | Specifically extends `dnstwist`-style hunting with automated visual comparison. | Heavier runtime; lacks passive CT/NRD discovery and modern LLM/intent analysis. |
| **`Certstream` + `phishing_catcher`** | Python / WebSocket | Real-time Certificate Transparency log streaming + heuristic keyword/entropy scoring | Catches **combosquatting** and zero-day phishing domains seconds after TLS issuance. | High volume/noise; only sees domains that obtain TLS certificates; public demo feed reliability varies (best self-hosted). |
| **`openSquat`** | Python | Passive daily Newly Registered Domain (NRD) list scanning + fuzzy matching | Catches brand-new combosquatting and typosquatting domains without DNS brute-forcing. | Batch (daily) rather than real-time; depends on upstream NRD feed quality. |
| **`dnstwister`** | Python (Web / API) | Continuous `dnstwist` wrapper + change monitoring + REST API | "Set-and-forget" continuous monitoring & alerting on DNS/MX changes. | Still bounded by active permutation space unless paired with CT/NRD feeds. |
| **`AIL` (typo-squatting module, CIRCL)** | Python (Platform) | Enterprise leak/threat-intel correlation + typosquatting tracking | Built for CERTs/SOCs; correlates domains with leaks and longitudinal infrastructure. | Heavyweight to deploy and operate for small teams. |
| **`Have I Been Squatted`** *(Community → SaaS)* | Web Platform | CT logs + active DNS + automated risk scoring + infrastructure pivoting | Modern gold-standard UX for proactive staged-phishing detection. | Closed/commercialized core features at scale. |
| **Enterprise Vendors** *(MarkMonitor, Bolster, Doppel, Recorded Future)* | Commercial SaaS | Global CT/pDNS/NRD + CV/LLM + automated legal takedowns | Full lifecycle including registrar/host takedown SLA and brand-protection sinkholing. | Expensive enterprise licensing (\$10k–\$100k+/yr). |

---

### 4.3 Gap Analysis: Where a New Project Can Differentiate

If you decide to build your own system rather than just running `dnstwist`, the strongest open-source gaps to target are:

1. **Hybrid Discovery (Active + Passive Unified):** Combining `dnstwist`-style permutation fuzzing *with* live CT-log streaming and daily NRD scanning inside one unified state database.
2. **Noise-First Filtering (Benign Infrastructure Classifier):** Automatically suppressing brand-protection registrars (`markmonitor.com`, `cscdns.net`), domain parking networks (`above.com`, `sedoparking.com`, `bodis.com`), and wildcard DNS—solving the exact noise issue visible in the screenshot.
3. **Lifecycle State-Change Alerting:** Alerting not just when a domain is registered, but when a previously dormant look-alike *activates* (new `MX` record, fresh Let's Encrypt cert, or newly deployed login form).
4. **Lightweight Multimodal / LLM Triage (PhishLLM-inspired):** Instead of running heavy GPU CV pipelines on every domain, using cheap deterministic signals to filter down to the top ~1–2% suspicious live sites, then running a single VLM/LLM call on the rendered screenshot + DOM to output a structured verdict and takedown evidence report.
