"""Artifact storage abstraction supporting local filesystem (dev) and S3/MinIO (prod)."""

from __future__ import annotations

from pathlib import Path
from typing import Protocol

from copymaster.core.config import Settings, get_settings


class ArtifactStorage(Protocol):
    async def put_bytes(self, key: str, data: bytes, content_type: str = "application/octet-stream") -> str: ...
    async def get_bytes(self, key: str) -> bytes | None: ...
    def resolve_local_path(self, key: str) -> Path | None: ...


class LocalArtifactStorage:
    """Stores screenshots, HTML captures, and evidence bundles on the local filesystem."""

    def __init__(self, base_dir: Path) -> None:
        self.base_dir = base_dir.resolve()
        self.base_dir.mkdir(parents=True, exist_ok=True)

    def _safe_path(self, key: str) -> Path:
        clean = key.lstrip("/").replace("..", "_")
        target = (self.base_dir / clean).resolve()
        if not str(target).startswith(str(self.base_dir)):
            raise ValueError(f"Unsafe storage key: {key}")
        return target

    async def put_bytes(self, key: str, data: bytes, content_type: str = "application/octet-stream") -> str:
        path = self._safe_path(key)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return key

    async def get_bytes(self, key: str) -> bytes | None:
        path = self._safe_path(key)
        if not path.exists():
            return None
        return path.read_bytes()

    def resolve_local_path(self, key: str) -> Path | None:
        path = self._safe_path(key)
        return path if path.exists() else None


class S3ArtifactStorage:
    """S3 / MinIO storage backend using aioboto3 when installed."""

    def __init__(self, settings: Settings) -> None:
        self.endpoint = settings.storage_s3_endpoint
        self.bucket = settings.storage_s3_bucket
        self.access_key = settings.storage_s3_access_key
        self.secret_key = settings.storage_s3_secret_key

    async def put_bytes(self, key: str, data: bytes, content_type: str = "application/octet-stream") -> str:
        import aioboto3  # type: ignore[import-not-found]

        session = aioboto3.Session()
        async with session.client(
            "s3",
            endpoint_url=self.endpoint,
            aws_access_key_id=self.access_key,
            aws_secret_access_key=self.secret_key,
        ) as client:
            await client.put_object(Bucket=self.bucket, Key=key, Body=data, ContentType=content_type)
        return key

    async def get_bytes(self, key: str) -> bytes | None:
        import aioboto3  # type: ignore[import-not-found]

        session = aioboto3.Session()
        async with session.client(
            "s3",
            endpoint_url=self.endpoint,
            aws_access_key_id=self.access_key,
            aws_secret_access_key=self.secret_key,
        ) as client:
            try:
                resp = await client.get_object(Bucket=self.bucket, Key=key)
                return await resp["Body"].read()
            except Exception:
                return None

    def resolve_local_path(self, key: str) -> Path | None:
        return None


def get_storage(settings: Settings | None = None) -> ArtifactStorage:
    cfg = settings or get_settings()
    if cfg.storage_backend == "s3":
        return S3ArtifactStorage(cfg)
    return LocalArtifactStorage(cfg.storage_local_dir)
