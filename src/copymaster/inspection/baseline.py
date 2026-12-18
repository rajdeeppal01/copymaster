"""Brand baseline capture: snapshots the legitimate brand site for visual/DOM comparison."""

from __future__ import annotations

from datetime import UTC, datetime

from copymaster.core.models import Brand
from copymaster.core.storage import ArtifactStorage
from copymaster.inspection.browser import BrowserInspector


async def capture_brand_baseline(
    brand: Brand,
    storage: ArtifactStorage,
    inspector: BrowserInspector | None = None,
    override_url: str | None = None,
) -> Brand:
    """Visit the brand's primary domain and persist its baseline screenshot, pHash, dHash, and DOM SimHash."""
    target_url = override_url or f"https://{brand.primary_domain}"
    browser = inspector or BrowserInspector()
    capture = await browser.inspect_url(target_url)

    brand.baseline_url = capture.final_url or target_url
    brand.baseline_title = capture.dom.title
    brand.baseline_phash = capture.phash
    brand.baseline_dhash = capture.dhash
    brand.baseline_dom_simhash = capture.dom.dom_simhash
    brand.baseline_favicon_hash = capture.favicon_hash
    brand.baseline_updated_at = datetime.now(UTC)

    if capture.screenshot_bytes:
        key = f"baselines/brand_{brand.id}.png"
        await storage.put_bytes(key, capture.screenshot_bytes, content_type="image/png")
        brand.baseline_screenshot_key = key

    return brand
