"""Workspace Security Notification Center API routes."""

import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select, update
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

    rows = (
        await db.scalars(
            select(Notification)
            .where(*filters)
            .order_by(Notification.created_at.desc())
            .limit(limit)
        )
    ).all()

    unread_rows = (
        await db.scalars(
            select(Notification.id).where(
                Notification.workspace_id == auth.workspace.id,
                Notification.user_id == auth.user.id,
                Notification.is_read.is_(False),
            )
        )
    ).all()

    return NotificationListResponse(
        items=[_to_item(r) for r in rows],
        unread_count=len(unread_rows),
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
