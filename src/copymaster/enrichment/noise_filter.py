"""Benign allowlist, defensive brand-protector, and domain-parking classifier."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from copymaster.core.config import get_settings
from copymaster.core.schemas import ASNInfo, DNSRecords, NoiseClassification, RDAPInfo
from copymaster.discovery.normalize import extract_registered_domain, to_punycode


def _load_yaml(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else {}


def _matches_any(values: list[str], patterns: list[str]) -> str | None:
    lowered_patterns = [p.lower() for p in patterns if p]
    for val in values:
        v = val.lower()
        for pat in lowered_patterns:
            if pat in v:
                return pat
    return None


class NoiseFilter:
    """Classifies candidates as `allowlisted`, `benign_defensive`, `parked`, or `unknown`."""

    def __init__(self, rules_dir: Path | None = None) -> None:
        base = rules_dir or get_settings().rules_dir
        self.brand_protectors = _load_yaml(base / "brand_protectors.yaml")
        self.parking_providers = _load_yaml(base / "parking_providers.yaml")

    def classify(
        self,
        domain: str,
        dns_records: DNSRecords,
        rdap: RDAPInfo | None = None,
        asn: ASNInfo | None = None,
        allowlist_domains: list[str] | None = None,
        allowlist_mx_patterns: list[str] | None = None,
        allowlist_asns: list[str] | None = None,
        html_text: str | None = None,
    ) -> NoiseClassification:
        puny = to_punycode(domain)
        reg = extract_registered_domain(puny)

        # 1. Explicit brand allowlists
        norm_allow_domains = {to_punycode(d) for d in (allowlist_domains or [])}
        if puny in norm_allow_domains or reg in norm_allow_domains:
            return NoiseClassification(category="allowlisted", reason=f"Domain matched brand allowlist ({reg})")

        mx_allow = _matches_any(dns_records.mx, allowlist_mx_patterns or [])
        if mx_allow:
            return NoiseClassification(category="allowlisted", reason=f"MX matched brand allowlist ({mx_allow})")

        if asn and asn.asn and allowlist_asns:
            norm_asns = {a.upper() for a in allowlist_asns}
            if asn.asn.upper() in norm_asns:
                return NoiseClassification(category="allowlisted", reason=f"ASN matched brand allowlist ({asn.asn})")

        # 2. Defensive brand-protection registrars/MX/NS (e.g., bh.markmonitor.com)
        bp_mx = _matches_any(dns_records.mx, self.brand_protectors.get("mx_patterns", []))
        if bp_mx:
            return NoiseClassification(
                category="benign_defensive",
                reason=f"Brand-protection MX sinkhole ({bp_mx})",
            )

        bp_ns = _matches_any(dns_records.ns, self.brand_protectors.get("ns_patterns", []))
        if bp_ns:
            return NoiseClassification(
                category="benign_defensive",
                reason=f"Brand-protection nameserver ({bp_ns})",
            )

        if rdap and rdap.registrar:
            bp_reg = _matches_any([rdap.registrar], self.brand_protectors.get("registrar_patterns", []))
            if bp_reg:
                return NoiseClassification(
                    category="benign_defensive",
                    reason=f"Brand-protection registrar ({rdap.registrar})",
                )

        # 3. Domain parking networks (e.g., park-mx.above.com, sedoparking.com)
        pk_mx = _matches_any(dns_records.mx, self.parking_providers.get("mx_patterns", []))
        if pk_mx:
            return NoiseClassification(category="parked", reason=f"Parking MX provider ({pk_mx})")

        pk_ns = _matches_any(dns_records.ns, self.parking_providers.get("ns_patterns", []))
        if pk_ns:
            return NoiseClassification(category="parked", reason=f"Parking nameserver ({pk_ns})")

        if html_text:
            pk_html = _matches_any([html_text[:8000]], self.parking_providers.get("html_markers", []))
            if pk_html:
                return NoiseClassification(category="parked", reason=f"Parking HTML marker ('{pk_html}')")

        return NoiseClassification(category="unknown", reason=None)
