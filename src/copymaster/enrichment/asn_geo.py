"""Zero-key IP-to-ASN and Country enrichment via Team Cymru DNS service."""

from __future__ import annotations

import ipaddress

import dns.asyncresolver

from copymaster.core.schemas import ASNInfo


class AsyncASNLookup:
    """Queries Team Cymru DNS origin records to map IPv4 addresses to ASN, country, and org."""

    def __init__(self, timeout_seconds: float = 3.0) -> None:
        self._resolver = dns.asyncresolver.Resolver(configure=True)
        self._resolver.lifetime = timeout_seconds
        self._resolver.timeout = timeout_seconds
        self._ip_cache: dict[str, ASNInfo] = {}
        self._asn_org_cache: dict[str, str] = {}

    async def _lookup_asn_org(self, asn: str) -> str | None:
        if asn in self._asn_org_cache:
            return self._asn_org_cache[asn]
        try:
            ans = await self._resolver.resolve(f"AS{asn}.asn.cymru.com", "TXT")
            raw = ans[0].to_text().strip('"')
            parts = [p.strip() for p in raw.split("|")]
            if len(parts) >= 5:
                org = parts[4]
                self._asn_org_cache[asn] = org
                return org
        except Exception:
            return None
        return None

    async def lookup_ip(self, ip: str) -> ASNInfo:
        if ip in self._ip_cache:
            return self._ip_cache[ip]
        try:
            parsed = ipaddress.ip_address(ip)
        except ValueError:
            return ASNInfo()

        if parsed.is_private or parsed.is_loopback or parsed.version != 4:
            return ASNInfo()

        reversed_octets = ".".join(reversed(ip.split(".")))
        query = f"{reversed_octets}.origin.asn.cymru.com"
        try:
            ans = await self._resolver.resolve(query, "TXT")
            raw = ans[0].to_text().strip('"')
            # Format: "ASN | BGP Prefix | CC | Registry | Allocated"
            parts = [p.strip() for p in raw.split("|")]
            asn_num = parts[0].split()[0] if parts and parts[0] else None
            country = parts[2] if len(parts) >= 3 and parts[2] else None
            org = await self._lookup_asn_org(asn_num) if asn_num else None
            info = ASNInfo(asn=f"AS{asn_num}" if asn_num else None, org=org, country=country)
        except Exception:
            info = ASNInfo()

        self._ip_cache[ip] = info
        return info
