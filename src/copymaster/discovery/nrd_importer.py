"""Batch Newly Registered Domain (NRD) / zone-file feed matcher."""

from __future__ import annotations

import csv
from pathlib import Path

from copymaster.core.schemas import DiscoveredCandidate
from copymaster.discovery.ct_stream import BrandDomainMatcher


def match_nrd_file(file_path: Path, matcher: BrandDomainMatcher) -> list[DiscoveredCandidate]:
    """Scan a plain-text (one domain per line) or CSV NRD feed against watched brands."""
    if not file_path.exists():
        raise FileNotFoundError(f"NRD feed not found: {file_path}")

    matches: list[DiscoveredCandidate] = []
    seen: set[tuple[int | None, str]] = set()

    if file_path.suffix.lower() == ".csv":
        with file_path.open("r", encoding="utf-8", errors="ignore", newline="") as handle:
            reader = csv.reader(handle)
            for row in reader:
                if not row:
                    continue
                domain = row[0].strip()
                if domain.lower() in {"domain", "domain_name", "hostname"}:
                    continue
                for hit in matcher.match_domain(domain, discovery_source="nrd_feed"):
                    key = (hit.brand_id, hit.punycode)
                    if key not in seen:
                        seen.add(key)
                        matches.append(hit)
    else:
        with file_path.open("r", encoding="utf-8", errors="ignore") as handle:
            for line in handle:
                domain = line.strip().split()[0] if line.strip() else ""
                if not domain or domain.startswith("#"):
                    continue
                for hit in matcher.match_domain(domain, discovery_source="nrd_feed"):
                    key = (hit.brand_id, hit.punycode)
                    if key not in seen:
                        seen.add(key)
                        matches.append(hit)

    return matches
