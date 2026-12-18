"""Perceptual image hashing, DOM structural SimHash, favicon hashing, and login form heuristics."""

from __future__ import annotations

import base64
import hashlib
import io
import re
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse

import imagehash
import mmh3
from bs4 import BeautifulSoup
from PIL import Image

from copymaster.discovery.normalize import extract_registered_domain

_OTP_KEYWORDS = ("otp", "2fa", "mfa", "verification code", "one-time", "passcode", "auth code", "sms code")


@dataclass
class DOMAnalysis:
    title: str | None = None
    visible_text_snippet: str = ""
    dom_simhash: str = ""
    has_password_field: bool = False
    has_otp_field: bool = False
    form_field_names: list[str] = field(default_factory=list)
    external_form_actions: list[str] = field(default_factory=list)
    favicon_url: str | None = None


def compute_image_hashes(png_bytes: bytes) -> tuple[str | None, str | None]:
    """Compute perceptual hash (pHash) and difference hash (dHash) from PNG/JPEG bytes."""
    if not png_bytes:
        return None, None
    try:
        img = Image.open(io.BytesIO(png_bytes)).convert("RGB")
        phash = str(imagehash.phash(img))
        dhash = str(imagehash.dhash(img))
        return phash, dhash
    except Exception:
        return None, None


def compute_visual_similarity(
    phash_a: str | None,
    phash_b: str | None,
    dhash_a: str | None = None,
    dhash_b: str | None = None,
) -> float:
    """Return normalized visual similarity in [0.0, 1.0] combining pHash and dHash."""
    scores: list[float] = []
    if phash_a and phash_b:
        try:
            ha = imagehash.hex_to_hash(phash_a)
            hb = imagehash.hex_to_hash(phash_b)
            max_bits = ha.hash.size
            scores.append(max(0.0, 1.0 - (ha - hb) / max_bits))
        except Exception:
            pass
    if dhash_a and dhash_b:
        try:
            ha = imagehash.hex_to_hash(dhash_a)
            hb = imagehash.hex_to_hash(dhash_b)
            max_bits = ha.hash.size
            scores.append(max(0.0, 1.0 - (ha - hb) / max_bits))
        except Exception:
            pass
    if not scores:
        return 0.0
    return round(sum(scores) / len(scores), 4)


def compute_dom_simhash(html: str) -> str:
    """Compute a 64-bit SimHash over structural HTML tags and normalized text tokens."""
    if not html:
        return ""
    soup = BeautifulSoup(html, "html.parser")
    for tag in soup(["script", "style", "noscript", "svg"]):
        tag.decompose()

    tokens: list[str] = []
    # Structural skeleton tokens (tag + class/id/input type)
    for elem in soup.find_all(True):
        name = elem.name.lower()
        t_type = str(elem.get("type", "")).lower()
        tokens.append(f"tag:{name}:{t_type}" if t_type else f"tag:{name}")

    # Normalized visible words
    text = soup.get_text(" ", strip=True).lower()
    words = re.findall(r"[a-z0-9]{3,}", text)
    tokens.extend(words[:500])

    if not tokens:
        return ""

    vector = [0] * 64
    for tok in tokens:
        digest = int.from_bytes(hashlib.blake2b(tok.encode("utf-8"), digest_size=8).digest(), "big")
        for bit in range(64):
            if (digest >> bit) & 1:
                vector[bit] += 1
            else:
                vector[bit] -= 1

    fingerprint = 0
    for bit, val in enumerate(vector):
        if val >= 0:
            fingerprint |= 1 << bit
    return f"{fingerprint:016x}"


def compute_simhash_similarity(hash_a: str | None, hash_b: str | None) -> float:
    """Return normalized 64-bit SimHash similarity in [0.0, 1.0]."""
    if not hash_a or not hash_b:
        return 0.0
    try:
        va = int(hash_a, 16)
        vb = int(hash_b, 16)
        hamming = (va ^ vb).bit_count()
        return round(max(0.0, 1.0 - hamming / 64.0), 4)
    except ValueError:
        return 0.0


def compute_favicon_hash(favicon_bytes: bytes | None) -> str | None:
    """Compute Shodan-compatible MurmurHash3 of base64-encoded favicon bytes."""
    if not favicon_bytes:
        return None
    b64 = base64.encodebytes(favicon_bytes)
    return str(mmh3.hash(b64))


def analyze_dom(html: str, page_url: str) -> DOMAnalysis:
    """Extract page title, sanitized text, SimHash, login/OTP heuristics, and external form actions."""
    soup = BeautifulSoup(html or "", "html.parser")
    title = soup.title.string.strip()[:512] if soup.title and soup.title.string else None

    # Find favicon link before stripping tags
    favicon_url: str | None = None
    for link in soup.find_all("link"):
        rel = " ".join(link.get("rel") or []).lower()
        href = link.get("href")
        if "icon" in rel and href:
            favicon_url = urljoin(page_url, str(href))
            break
    if not favicon_url and page_url:
        parsed = urlparse(page_url)
        if parsed.scheme and parsed.netloc:
            favicon_url = f"{parsed.scheme}://{parsed.netloc}/favicon.ico"

    page_reg_domain = extract_registered_domain(urlparse(page_url).hostname or "")

    has_password = False
    has_otp = False
    form_fields: list[str] = []
    external_actions: list[str] = []

    for inp in soup.find_all("input"):
        inp_type = str(inp.get("type", "text")).lower()
        name = str(inp.get("name") or inp.get("id") or inp.get("placeholder") or "").strip()
        if name:
            form_fields.append(f"{inp_type}:{name[:40]}")
        if inp_type == "password":
            has_password = True
        combined = f"{inp_type} {name} {inp.get('autocomplete', '')}".lower()
        if any(k in combined for k in ("otp", "one-time-code", "2fa", "mfa", "totp", "passcode")):
            has_otp = True

    for form in soup.find_all("form"):
        action = str(form.get("action") or "").strip()
        if not action or action.startswith("#") or action.startswith("javascript:"):
            continue
        resolved = urljoin(page_url, action)
        action_host = urlparse(resolved).hostname or ""
        if action_host and page_reg_domain:
            action_reg = extract_registered_domain(action_host)
            if action_reg != page_reg_domain:
                external_actions.append(resolved[:256])

    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()
    visible_text = re.sub(r"\s+", " ", soup.get_text(" ", strip=True))
    if not has_otp and any(k in visible_text.lower() for k in _OTP_KEYWORDS):
        has_otp = True

    return DOMAnalysis(
        title=title,
        visible_text_snippet=visible_text[:2500],
        dom_simhash=compute_dom_simhash(html),
        has_password_field=has_password,
        has_otp_field=has_otp,
        form_field_names=form_fields[:25],
        external_form_actions=sorted(set(external_actions)),
        favicon_url=favicon_url,
    )
