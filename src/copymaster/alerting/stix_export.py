"""STIX 2.1 Indicator bundle exporter for SIEM and Threat Intelligence Platform (TIP) ingestion."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from copymaster.core.models import Brand, CandidateDomain


def build_stix_bundle(brand: Brand, candidates: list[CandidateDomain]) -> dict[str, Any]:
    """Build a valid STIX 2.1 JSON bundle of domain-name indicators for suspicious/phishing candidates."""
    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    objects: list[dict[str, Any]] = []

    for c in candidates:
        ind_id = f"indicator--{uuid.uuid5(uuid.NAMESPACE_DNS, f'copymaster:{brand.primary_domain}:{c.punycode}')}"
        pattern = f"[domain-name:value = '{c.punycode}']"
        labels = ["phishing", "brand-impersonation", f"fuzzer:{c.fuzzer}", f"status:{c.status}"]
        if c.dns_mx:
            labels.append("email-phishing-capable")

        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": ind_id,
                "created": now,
                "modified": now,
                "name": f"Look-alike domain for {brand.name}: {c.domain}",
                "description": (
                    f"CopyMaster flagged {c.domain} ({c.punycode}) targeting {brand.name} "
                    f"({brand.primary_domain}) with risk score {c.final_score}/100 ({c.status})."
                ),
                "indicator_types": ["malicious-activity", "attribution"],
                "pattern": pattern,
                "pattern_type": "stix",
                "valid_from": now,
                "confidence": min(100, max(10, c.final_score)),
                "labels": labels,
                "x_copymaster_score": c.final_score,
                "x_copymaster_dns_a": c.dns_a,
                "x_copymaster_dns_mx": c.dns_mx,
            }
        )

    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": objects,
    }
