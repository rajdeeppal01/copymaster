"""Alert feed, acknowledgement, WebSocket live notifications, and artifact image serving."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from copymaster.alerting.webhooks import alert_hub
from copymaster.core.auth import is_websocket_authenticated, require_api_auth
from copymaster.core.database import get_db
from copymaster.core.models import Alert
from copymaster.core.schemas import AlertRead
from copymaster.core.storage import get_storage

router = APIRouter(tags=["alerts"])


@router.get("/api/alerts", response_model=list[AlertRead], dependencies=[Depends(require_api_auth)])
async def list_alerts(
    unacknowledged_only: bool = False,
    limit: int = 100,
    db: AsyncSession = Depends(get_db),
) -> list[Alert]:
    stmt = select(Alert)
    if unacknowledged_only:
        stmt = stmt.where(Alert.acknowledged.is_(False))
    stmt = stmt.order_by(Alert.created_at.desc()).limit(limit)
    return list((await db.execute(stmt)).scalars().all())


@router.post("/api/alerts/{alert_id}/ack", response_model=AlertRead, dependencies=[Depends(require_api_auth)])
async def acknowledge_alert(alert_id: int, db: AsyncSession = Depends(get_db)) -> Alert:
    alert = (await db.execute(select(Alert).where(Alert.id == alert_id))).scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.acknowledged = True
    await db.flush()
    await db.refresh(alert)
    return alert


@router.get("/api/artifacts/{artifact_key:path}", dependencies=[Depends(require_api_auth)])
async def serve_artifact(artifact_key: str) -> Response:
    data = await get_storage().get_bytes(artifact_key)
    if data is None:
        raise HTTPException(status_code=404, detail="Artifact not found")
    media_type = "image/png" if artifact_key.endswith(".png") else "application/octet-stream"
    return Response(content=data, media_type=media_type)


@router.websocket("/ws/alerts")
async def alerts_websocket(websocket: WebSocket) -> None:
    if not is_websocket_authenticated(websocket):
        await websocket.close(code=1008)
        return
    await websocket.accept()
    alert_hub.connect(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        alert_hub.disconnect(websocket)
