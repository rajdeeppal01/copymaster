"""Real-time Certificate Transparency (CT) log matcher and Certstream WebSocket consumer."""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import AsyncIterator, Iterable
from dataclasses import dataclass

from rapidfuzz import fuzz

from copymaster.core.schemas import DiscoveredCandidate
from copymaster.discovery.normalize import (
    AhoCorasickMatcher,
    confusable_skeleton,
    extract_registered_domain,
    extract_sld,
    has_mixed_script_or_idn,
    to_punycode,
    to_unicode_domain,
)

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class BrandWatchTarget:
    brand_id: int
    name: str
    primary_domain: str
    keywords: tuple[str, ...]
    allowlist_domains: frozenset[str]


class BrandDomainMatcher:
    """High-speed matcher combining Aho-Corasick substring pre-filtering, UTS #39
    confusable skeletons, and RapidFuzz edit similarity for CT logs and NRD feeds.
    """

    def __init__(self, targets: Iterable[BrandWatchTarget], fuzzy_threshold: float = 82.0) -> None:
        self.targets_by_id: dict[int, BrandWatchTarget] = {t.brand_id: t for t in targets}
        self.fuzzy_threshold = fuzzy_threshold
        self._ac = AhoCorasickMatcher()
        self._keyword_pairs: list[tuple[str, int]] = []

        for target in self.targets_by_id.values():
            base_keywords = set(target.keywords)
            sld = extract_sld(target.primary_domain)
            if sld:
                base_keywords.add(sld)
            for kw in base_keywords:
                skel = confusable_skeleton(kw).strip()
                if len(skel) >= 3:
                    self._ac.add_pattern(skel, target.brand_id)
                    self._keyword_pairs.append((skel, target.brand_id))
        self._ac.build()

    def _is_allowlisted(self, target: BrandWatchTarget, punycode_domain: str) -> bool:
        reg = extract_registered_domain(punycode_domain)
        if reg == to_punycode(target.primary_domain):
            return True
        return reg in target.allowlist_domains or punycode_domain in target.allowlist_domains

    def match_domain(
        self,
        raw_domain: str,
        discovery_source: str = "ct_stream",
        tls_issuer: str | None = None,
    ) -> list[DiscoveredCandidate]:
        """Return matching look-alike candidates for a single observed hostname."""
        cleaned = raw_domain.strip().lower().lstrip("*.")
        if not cleaned or "." not in cleaned:
            return []

        puny = to_punycode(cleaned)
        unicode_dom = to_unicode_domain(puny)
        skeleton_full = confusable_skeleton(unicode_dom)
        skeleton_sld = confusable_skeleton(extract_sld(unicode_dom))

        matched_brands: dict[int, str] = {}

        # 1. O(n) Aho-Corasick exact/confusable substring hit (catches combosquatting & homoglyphs)
        for keyword, brand_id in self._ac.search(skeleton_full):
            target = self.targets_by_id[brand_id]
            if self._is_allowlisted(target, puny):
                continue
            if has_mixed_script_or_idn(unicode_dom):
                matched_brands[brand_id] = "ct-homoglyph"
            elif skeleton_sld == keyword:
                matched_brands[brand_id] = "ct-tld-swap"
            else:
                matched_brands[brand_id] = "ct-combosquat"

        # 2. Fuzzy similarity on the second-level domain (catches typosquatting in CT/NRDs)
        if len(skeleton_sld) >= 4:
            for keyword, brand_id in self._keyword_pairs:
                if brand_id in matched_brands:
                    continue
                if abs(len(skeleton_sld) - len(keyword)) > 2:
                    continue
                target = self.targets_by_id[brand_id]
                if self._is_allowlisted(target, puny):
                    continue
                score = fuzz.ratio(skeleton_sld, keyword)
                if score >= self.fuzzy_threshold:
                    matched_brands[brand_id] = "ct-typosquat"

        return [
            DiscoveredCandidate(
                domain=unicode_dom,
                punycode=puny,
                fuzzer=fuzzer,
                discovery_source=discovery_source,
                brand_id=brand_id,
                tls_issuer=tls_issuer,
            )
            for brand_id, fuzzer in matched_brands.items()
        ]

    def match_ct_event(self, payload: dict) -> list[DiscoveredCandidate]:
        """Parse a Certstream `certificate_update` message and match all SAN domains."""
        if payload.get("message_type") != "certificate_update":
            return []
        data = payload.get("data", {})
        leaf = data.get("leaf_cert", {})
        all_domains = leaf.get("all_domains") or []
        issuer_dict = leaf.get("issuer") or {}
        issuer = issuer_dict.get("O") or issuer_dict.get("CN") or issuer_dict.get("aggregated")

        results: list[DiscoveredCandidate] = []
        seen: set[tuple[int | None, str]] = set()
        for host in all_domains:
            for candidate in self.match_domain(str(host), discovery_source="ct_stream", tls_issuer=issuer):
                key = (candidate.brand_id, candidate.punycode)
                if key not in seen:
                    seen.add(key)
                    results.append(candidate)
        return results


async def stream_certstream_matches(
    matcher: BrandDomainMatcher,
    stream_url: str = "wss://certstream.calidog.io/",
    max_events: int | None = None,
) -> AsyncIterator[DiscoveredCandidate]:
    """Connect to a Certstream WebSocket feed and yield matched look-alike candidates."""
    import websockets

    events_seen = 0
    backoff = 1.0

    while True:
        try:
            async with websockets.connect(stream_url, ping_interval=20, ping_timeout=20) as ws:
                backoff = 1.0
                logger.info("Connected to CT stream at %s", stream_url)
                async for raw_msg in ws:
                    events_seen += 1
                    try:
                        payload = json.loads(raw_msg)
                    except json.JSONDecodeError:
                        continue
                    for match in matcher.match_ct_event(payload):
                        yield match
                    if max_events is not None and events_seen >= max_events:
                        return
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("CT stream disconnected (%s); reconnecting in %.1fs", exc, backoff)
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2.0, 30.0)
