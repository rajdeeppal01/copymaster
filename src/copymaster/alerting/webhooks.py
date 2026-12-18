"""Slack/generic webhook alert dispatcher and live WebSocket broadcast hub."""

from __future__ import annotations

import logging
from typing import Any

import httpx

from copymaster.core.config import Settings, get_settings
from copymaster.core.models import Alert, Brand, CandidateDomain

logger = logging.getLogger(__name__)


class AlertBroadcastHub:
    """In-memory pub/sub hub streaming new alerts to connected dashboard WebSocket clients."""

    def __init__(self) -> None:
        self._connections: set[Any] = set()

    def connect(self, ws: Any) -> None:
        self._connections.add(ws)

    def disconnect(self, ws: Any) -> None:
        self._connections.discard(ws)

    async def broadcast(self, event: dict[str, Any]) -> None:
        dead: list[Any] = []
        for ws in list(self._connections):
            try:
                await ws.send_json(event)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self._connections.discard(ws)


alert_hub = AlertBroadcastHub()


async def dispatch_alert(
    alert: Alert,
    brand: Brand,
    candidate: CandidateDomain,
    settings: Settings | None = None,
) -> list[str]:
    """Send alert payload to configured webhooks and connected WebSocket dashboard clients."""
    cfg = settings or get_settings()
    channels: list[str] = ["dashboard_ws"]

    payload = {
        "alert_id": alert.id,
        "severity": alert.severity,
        "risk_score": alert.risk_score,
        "brand": brand.name,
        "primary_domain": brand.primary_domain,
        "domain": candidate.domain,
        "punycode": candidate.punycode,
        "status": candidate.status,
        "fuzzer": candidate.fuzzer,
        "source": candidate.discovery_source,
        "dns_a": candidate.dns_a,
        "dns_mx": candidate.dns_mx,
        "title": alert.title,
        "summary": alert.summary,
    }

    await alert_hub.broadcast({"type": "alert", "data": payload})

    async with httpx.AsyncClient(timeout=8.0) as client:
        if cfg.slack_webhook_url:
            slack_body = {
                "text": (
                    f"*[{alert.severity.upper()}] {alert.title}* (Score: `{alert.risk_score}/100`)\n"
                    f"Target Brand: *{brand.name}* (`{brand.primary_domain}`)\n"
                    f"Domain: `{candidate.domain}` (`{candidate.punycode}`) | Fuzzer: `{candidate.fuzzer}`\n"
                    f"IPs: `{', '.join(candidate.dns_a) or 'None'}` | MX: `{', '.join(candidate.dns_mx) or 'None'}`\n"
                    f"{alert.summary}"
                )
            }
            try:
                resp = await client.post(cfg.slack_webhook_url, json=slack_body)
                if resp.status_code < 300:
                    channels.append("slack")
            except Exception as exc:
                logger.warning("Slack webhook dispatch failed: %s", exc)

        if cfg.generic_webhook_url:
            try:
                resp = await client.post(cfg.generic_webhook_url, json=payload)
                if resp.status_code < 300:
                    channels.append("webhook")
            except Exception as exc:
                logger.warning("Generic webhook dispatch failed: %s", exc)

    alert.dispatched_channels = channels
    return channels
