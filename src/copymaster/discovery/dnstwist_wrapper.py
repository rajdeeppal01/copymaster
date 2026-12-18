"""Wrapper around the open-source `dnstwist` permutation engine."""

from __future__ import annotations

import logging
from pathlib import Path

from copymaster.core.config import get_settings
from copymaster.core.schemas import DiscoveredCandidate
from copymaster.discovery.normalize import to_punycode, to_unicode_domain

logger = logging.getLogger(__name__)


def load_combosquat_dictionary(path: Path | None = None) -> list[str]:
    """Load combosquatting dictionary words from config/rules/dictionaries/combosquat.txt."""
    dict_path = path or (get_settings().rules_dir / "dictionaries" / "combosquat.txt")
    if not dict_path.exists():
        return ["login", "secure", "verify", "account", "support", "billing", "sso"]
    return [
        line.strip().lower()
        for line in dict_path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]


def generate_dnstwist_candidates(
    primary_domain: str,
    brand_id: int | None = None,
    include_dictionary: bool = False,
    tlds: list[str] | None = None,
    max_candidates: int | None = None,
    dictionary_path: Path | None = None,
) -> list[DiscoveredCandidate]:
    """Generate look-alike domain permutations by wrapping `dnstwist.Fuzzer`.

    Does NOT perform DNS resolution here so our own async DNS pool (with wildcard
    suppression, RDAP, and benign/parking filtering) owns all network I/O.
    """
    import dnstwist  # type: ignore[import-untyped]

    dictionary = load_combosquat_dictionary(dictionary_path) if include_dictionary else []
    tld_list = [t.lstrip(".").lower() for t in (tlds or []) if t.strip()]

    fuzzer = dnstwist.Fuzzer(
        domain=primary_domain,
        dictionary=dictionary,
        tld_dictionary=tld_list,
    )
    fuzzer.generate()

    seen_punycode: set[str] = set()
    candidates: list[DiscoveredCandidate] = []
    primary_punycode = to_punycode(primary_domain)

    for entry in fuzzer.domains:
        raw_domain = str(entry.get("domain", "")).strip().lower()
        fuzzer_name = str(entry.get("fuzzer", "unknown")).strip()
        if not raw_domain:
            continue
        # Skip the untouched original domain itself
        puny = to_punycode(raw_domain)
        if puny == primary_punycode or fuzzer_name == "*original":
            continue
        if puny in seen_punycode:
            continue
        seen_punycode.add(puny)

        display_domain = to_unicode_domain(puny)
        candidates.append(
            DiscoveredCandidate(
                domain=display_domain,
                punycode=puny,
                fuzzer=fuzzer_name,
                discovery_source="dnstwist",
                brand_id=brand_id,
            )
        )
        if max_candidates is not None and len(candidates) >= max_candidates:
            break

    logger.info(
        "dnstwist generated %d unique candidates for %s (dictionary=%s)",
        len(candidates),
        primary_domain,
        include_dictionary,
    )
    return candidates
