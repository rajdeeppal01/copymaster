"""SSRF protection validator blocking private, loopback, link-local, and cloud metadata IPs."""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse


class SSRFBlockedError(ValueError):
    """Raised when a URL resolves to a disallowed private, loopback, or metadata IP."""


_BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata",
}


def is_ip_public(ip_str: str) -> bool:
    """Return True strictly for globally routable public IPv4/IPv6 addresses."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False

    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return False
    # Explicitly block CGNAT 100.64.0.0/10 as well
    if addr.version == 4 and addr in ipaddress.ip_network("100.64.0.0/10"):
        return False
    return True


def validate_url_safe(url: str, allow_private: bool = False) -> list[str]:
    """Validate URL scheme and ensure all resolved IPs are public (unless explicitly allowed)."""
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise SSRFBlockedError(f"Disallowed URL scheme: {parsed.scheme!r}")

    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise SSRFBlockedError("URL missing hostname")

    if not allow_private and host in _BLOCKED_HOSTNAMES:
        raise SSRFBlockedError(f"Blocked internal hostname: {host}")

    # Direct IP literal check
    try:
        ipaddress.ip_address(host)
        if not allow_private and not is_ip_public(host):
            raise SSRFBlockedError(f"Blocked non-public IP literal: {host}")
        return [host]
    except ValueError:
        pass

    # Resolve hostname via OS/system resolver and verify every returned IP
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80))
    except socket.gaierror as exc:
        raise SSRFBlockedError(f"Unable to resolve host {host}: {exc}") from exc

    resolved_ips = sorted({str(info[4][0]) for info in infos})
    if not resolved_ips:
        raise SSRFBlockedError(f"No IP addresses resolved for host {host}")

    if not allow_private:
        for ip in resolved_ips:
            if not is_ip_public(ip):
                raise SSRFBlockedError(f"Blocked SSRF target {host} -> {ip}")

    return resolved_ips
