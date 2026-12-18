"""High-concurrency async DNS resolver with per-TLD wildcard DNS detection."""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Iterable

import dns.asyncresolver
import dns.exception
import dns.resolver

from copymaster.core.config import Settings, get_settings
from copymaster.core.schemas import DNSRecords
from copymaster.discovery.normalize import to_punycode


class AsyncDNSResolver:
    """Async DNS pool querying A, AAAA, MX, NS, TXT, and CNAME records with wildcard suppression."""

    def __init__(self, settings: Settings | None = None) -> None:
        cfg = settings or get_settings()
        self._resolver = dns.asyncresolver.Resolver(configure=True)
        if cfg.dns_nameservers:
            self._resolver.nameservers = list(cfg.dns_nameservers)
        self._resolver.lifetime = cfg.dns_timeout_seconds
        self._resolver.timeout = cfg.dns_timeout_seconds
        self._semaphore = asyncio.Semaphore(cfg.dns_concurrency)
        self._wildcard_cache: dict[str, set[str]] = {}
        self._wildcard_lock = asyncio.Lock()

    async def _query_rrset(self, domain: str, rdtype: str) -> list[str]:
        async with self._semaphore:
            try:
                answer = await self._resolver.resolve(domain, rdtype)
                values: list[str] = []
                for rdata in answer:
                    if rdtype == "MX":
                        values.append(str(rdata.exchange).rstrip(".").lower())
                    elif rdtype in {"NS", "CNAME"}:
                        values.append(str(rdata.target).rstrip(".").lower())
                    elif rdtype == "TXT":
                        text = "".join(
                            part.decode("utf-8", errors="ignore") if isinstance(part, bytes) else str(part)
                            for part in getattr(rdata, "strings", [str(rdata)])
                        )
                        values.append(text.strip('"'))
                    else:
                        values.append(rdata.to_text().strip())
                return sorted(set(values))
            except (
                dns.resolver.NXDOMAIN,
                dns.resolver.NoAnswer,
                dns.resolver.NoNameservers,
                dns.exception.Timeout,
                Exception,
            ):
                return []

    async def detect_tld_wildcards(self, tld: str) -> set[str]:
        """Probe random non-existent domains under a TLD to detect wildcard DNS IPs."""
        clean_tld = tld.lstrip(".").lower()
        if clean_tld in self._wildcard_cache:
            return self._wildcard_cache[clean_tld]

        async with self._wildcard_lock:
            if clean_tld in self._wildcard_cache:
                return self._wildcard_cache[clean_tld]
            probe1 = f"copymaster-wc-{uuid.uuid4().hex[:12]}.{clean_tld}"
            probe2 = f"copymaster-wc-{uuid.uuid4().hex[:12]}.{clean_tld}"
            ips1, ips2 = await asyncio.gather(
                self._query_rrset(probe1, "A"),
                self._query_rrset(probe2, "A"),
            )
            wildcard_ips = set(ips1) & set(ips2) if ips1 and ips2 else set()
            self._wildcard_cache[clean_tld] = wildcard_ips
            return wildcard_ips

    async def resolve_domain(self, domain: str, check_wildcard: bool = True) -> DNSRecords:
        """Resolve core DNS records for a single domain and strip wildcard responses."""
        puny = to_punycode(domain)
        tld = puny.rsplit(".", maxsplit=1)[-1] if "." in puny else ""

        wildcard_ips: set[str] = set()
        if check_wildcard and tld:
            wildcard_ips = await self.detect_tld_wildcards(tld)

        a_rec, aaaa_rec, mx_rec, ns_rec, txt_rec, cname_rec = await asyncio.gather(
            self._query_rrset(puny, "A"),
            self._query_rrset(puny, "AAAA"),
            self._query_rrset(puny, "MX"),
            self._query_rrset(puny, "NS"),
            self._query_rrset(puny, "TXT"),
            self._query_rrset(puny, "CNAME"),
        )

        is_wildcard = False
        if wildcard_ips and a_rec and set(a_rec).issubset(wildcard_ips) and not ns_rec and not mx_rec:
            is_wildcard = True
            a_rec = []

        is_registered = bool(a_rec or aaaa_rec or mx_rec or ns_rec or cname_rec)
        return DNSRecords(
            is_registered=is_registered,
            is_wildcard=is_wildcard,
            a=a_rec,
            aaaa=aaaa_rec,
            mx=mx_rec,
            ns=ns_rec,
            txt=txt_rec,
            cname=cname_rec,
        )

    async def resolve_many(self, domains: Iterable[str], check_wildcard: bool = True) -> dict[str, DNSRecords]:
        """Resolve a batch of domains concurrently."""
        unique = list(dict.fromkeys(to_punycode(d) for d in domains))
        results = await asyncio.gather(*(self.resolve_domain(d, check_wildcard=check_wildcard) for d in unique))
        return dict(zip(unique, results))
