"""Workspace Security Notification Center API routes + Live SSE Event Stream."""

from __future__ import annotations

import asyncio
import json
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import StreamingResponse
from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthContext, get_current_auth, get_db
from app.core.exceptions import ResourceNotFoundError
from app.models.governance import Notification
from app.schemas.auth import MessageResponse
from app.schemas.incidents_reports import NotificationItem, NotificationListResponse
from app.services.auth_service import ensure_utc

router = APIRouter(prefix="/notifications", tags=["Notification Center"])


def _to_item(n: Notification) -> NotificationItem:
    return NotificationItem(
        id=n.id,
        workspace_id=n.workspace_id,
        incident_id=n.incident_id,
        title=n.title,
        message=n.message,
        severity=n.severity,  # type: ignore[arg-type]
        category=n.category,
        is_read=n.is_read,
        read_at=ensure_utc(n.read_at) if n.read_at else None,
        created_at=ensure_utc(n.created_at),
    )


@router.get(
    "",
    response_model=NotificationListResponse,
    summary="List security notifications for the signed-in user in the active workspace",
)
async def list_notifications(
    unread_only: bool = Query(default=False),
    severity: Literal["info", "warning", "high", "critical"] | None = Query(default=None),
    category: str | None = Query(default=None, max_length=64),
    limit: int = Query(default=25, ge=1, le=100),
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> NotificationListResponse:
    """Return user notifications scoped strictly to the active workspace."""
    filters = [
        Notification.workspace_id == auth.workspace.id,
        Notification.user_id == auth.user.id,
    ]
    if unread_only:
        filters.append(Notification.is_read.is_(False))
    if severity is not None:
        filters.append(Notification.severity == severity)
    if category and category.strip():
        filters.append(Notification.category == category.strip())

    rows = (
        await db.scalars(
            select(Notification)
            .where(*filters)
            .order_by(Notification.created_at.desc())
            .limit(limit)
        )
    ).all()

    unread_count = int(
        (
            await db.scalar(
                select(func.count(Notification.id)).where(
                    Notification.workspace_id == auth.workspace.id,
                    Notification.user_id == auth.user.id,
                    Notification.is_read.is_(False),
                )
            )
        )
        or 0
    )

    return NotificationListResponse(
        items=[_to_item(r) for r in rows],
        unread_count=unread_count,
    )


@router.get(
    "/stream",
    summary="Stream real-time workspace security notifications over Server-Sent Events (SSE)",
)
async def stream_notifications(
    request: Request,
    poll_interval_seconds: float = Query(default=5.0, ge=0.5, le=30.0),
    max_events: int = Query(default=0, ge=0, le=50),
    auth: AuthContext = Depends(get_current_auth),
) -> StreamingResponse:
    """Push live unread notification snapshots to authenticated workspace subscribers."""
    session_factory = request.app.state.session_factory
    workspace_id = auth.workspace.id
    user_id = auth.user.id

    async def event_generator() -> AsyncIterator[str]:
        sent = 0
        last_signature: tuple[int, str | None] | None = None
        while True:
            if await request.is_disconnected():
                break

            async with session_factory() as session:
                rows = (
                    await session.scalars(
                        select(Notification)
                        .where(
                            Notification.workspace_id == workspace_id,
                            Notification.user_id == user_id,
                        )
                        .order_by(Notification.created_at.desc())
                        .limit(25)
                    )
                ).all()
                unread_count = int(
                    (
                        await session.scalar(
                            select(func.count(Notification.id)).where(
                                Notification.workspace_id == workspace_id,
                                Notification.user_id == user_id,
                                Notification.is_read.is_(False),
                            )
                        )
                    )
                    or 0
                )

            latest_id = str(rows[0].id) if rows else None
            signature = (unread_count, latest_id)

            if last_signature is None or signature != last_signature:
                payload = {
                    "unread_count": unread_count,
                    "items": [_to_item(r).model_dump(mode="json") for r in rows],
                    "timestamp": datetime.now(UTC).isoformat(),
                }
                yield f"event: notifications\ndata: {json.dumps(payload)}\n\n"
                last_signature = signature
            else:
                yield f": heartbeat {datetime.now(UTC).isoformat()}\n\n"

            sent += 1
            if max_events > 0 and sent >= max_events:
                break

            await asyncio.sleep(poll_interval_seconds)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache, no-store",
            "X-Accel-Buffering": "no",
        },
    )


@router.patch(
    "/{notification_id}/read",
    response_model=NotificationItem,
    summary="Mark a specific notification as read",
)
async def mark_notification_read(
    notification_id: uuid.UUID,
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> NotificationItem:
    """Mark one notification belonging to the active user & workspace as read."""
    notif = await db.scalar(
        select(Notification).where(
            Notification.id == notification_id,
            Notification.workspace_id == auth.workspace.id,
            Notification.user_id == auth.user.id,
        )
    )
    if notif is None:
        raise ResourceNotFoundError("Notification not found.")

    if not notif.is_read:
        notif.is_read = True
        notif.read_at = datetime.now(UTC)
        await db.commit()
        await db.refresh(notif)

    return _to_item(notif)


@router.post(
    "/read-all",
    response_model=MessageResponse,
    summary="Mark all unread workspace notifications as read",
)
async def mark_all_notifications_read(
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> MessageResponse:
    """Mark every unread notification for the signed-in user in this workspace as read."""
    now = datetime.now(UTC)
    await db.execute(
        update(Notification)
        .where(
            Notification.workspace_id == auth.workspace.id,
            Notification.user_id == auth.user.id,
            Notification.is_read.is_(False),
        )
        .values(is_read=True, read_at=now)
    )
    await db.commit()
    return MessageResponse(message="All notifications marked as read.")


@router.delete(
    "/read",
    response_model=MessageResponse,
    summary="Clear all read notifications for the signed-in user",
)
async def clear_read_notifications(
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> MessageResponse:
    """Remove all already-read notifications for the active user and workspace."""
    result = await db.execute(
        delete(Notification).where(
            Notification.workspace_id == auth.workspace.id,
            Notification.user_id == auth.user.id,
            Notification.is_read.is_(True),
        )
    )
    await db.commit()
    removed = result.rowcount or 0
    return MessageResponse(message=f"Cleared {removed} read notification(s).")


@router.delete(
    "/{notification_id}",
    response_model=MessageResponse,
    summary="Dismiss a notification for the signed-in user",
)
async def dismiss_notification(
    notification_id: uuid.UUID,
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> MessageResponse:
    """Delete one notification belonging to the active user and workspace."""
    notif = await db.scalar(
        select(Notification).where(
            Notification.id == notification_id,
            Notification.workspace_id == auth.workspace.id,
            Notification.user_id == auth.user.id,
        )
    )
    if notif is None:
        raise ResourceNotFoundError("Notification not found.")

    await db.delete(notif)
    await db.commit()
    return MessageResponse(message="Notification dismissed.")
