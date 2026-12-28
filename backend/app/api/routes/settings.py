"""Workspace settings, RBAC member management, and audit log endpoints."""

import csv
import io
import json
import math
import uuid
from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter, Depends, Query, Request, Response, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthContext, get_app_settings, get_current_auth, get_db, require_role
from app.core.config import Settings
from app.core.exceptions import (
    AuthorizationError,
    BadRequestError,
    ResourceConflictError,
    ResourceNotFoundError,
)
from app.core.rbac import ROLE_CAPABILITIES, ROLE_HIERARCHY
from app.core.security import sanitize_csv_cell
from app.models.auth import User, UserSession, WorkspaceMember
from app.models.governance import AuditLog
from app.schemas.auth import MessageResponse, WorkspaceSummary
from app.schemas.common import PaginationMeta
from app.schemas.settings import (
    AuditLogItem,
    AuditLogListResponse,
    IntegrationStatus,
    MemberAddRequest,
    MemberUpdateRequest,
    RoleCapabilityItem,
    WorkspaceMemberItem,
    WorkspaceSettingsResponse,
    WorkspaceUpdateRequest,
)
from app.services.audit import record_audit_event
from app.services.auth_service import ensure_utc
from app.services.pdf_reporter import generate_tabular_pdf_bytes

router = APIRouter(prefix="/settings", tags=["Workspace & Settings"])


async def _count_workspace_owners(db: AsyncSession, workspace_id: uuid.UUID) -> int:
    count = await db.scalar(
        select(func.count(WorkspaceMember.id)).where(
            WorkspaceMember.workspace_id == workspace_id,
            WorkspaceMember.role == "owner",
        )
    )
    return int(count or 0)


@router.get(
    "",
    response_model=WorkspaceSettingsResponse,
    summary="Retrieve workspace configuration, RBAC policy, and integration status",
)
async def get_workspace_settings(
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> WorkspaceSettingsResponse:
    """Return workspace summary and safe boolean integration readiness flags."""
    member_count = int(
        (
            await db.scalar(
                select(func.count(WorkspaceMember.id)).where(
                    WorkspaceMember.workspace_id == auth.workspace.id
                )
            )
        )
        or 0
    )
    now = datetime.now(UTC)
    active_session_count = int(
        (
            await db.scalar(
                select(func.count(UserSession.id)).where(
                    UserSession.user_id == auth.user.id,
                    UserSession.revoked_at.is_(None),
                    UserSession.expires_at > now,
                )
            )
        )
        or 0
    )

    integrations = IntegrationStatus(
        virustotal_configured=bool(
            settings.VIRUSTOTAL_API_KEY and settings.VIRUSTOTAL_API_KEY.get_secret_value().strip()
        ),
        urlhaus_configured=bool(
            settings.URLHAUS_AUTH_KEY and settings.URLHAUS_AUTH_KEY.get_secret_value().strip()
        ),
        llm_configured=bool(
            settings.LLM_API_KEY and settings.LLM_API_KEY.get_secret_value().strip()
        ),
        redis_configured=bool(settings.REDIS_URL),
    )

    return WorkspaceSettingsResponse(
        workspace=WorkspaceSummary.model_validate(auth.workspace),
        current_role=auth.role,
        member_count=member_count,
        active_session_count=active_session_count,
        integrations=integrations,
        rbac_roles=[RoleCapabilityItem(**item) for item in ROLE_CAPABILITIES],
    )


@router.patch(
    "/workspace",
    response_model=WorkspaceSummary,
    summary="Update workspace name or account type",
)
async def update_workspace(
    payload: WorkspaceUpdateRequest,
    request: Request,
    auth: AuthContext = Depends(require_role("admin")),
    db: AsyncSession = Depends(get_db),
) -> WorkspaceSummary:
    """Allow workspace admins/owners to update name; only owners can change account_type."""
    changes: dict[str, object] = {}

    if payload.name is not None:
        cleaned_name = payload.name.strip()
        if len(cleaned_name) < 2:
            raise BadRequestError("Workspace name must be at least 2 characters.")
        if cleaned_name != auth.workspace.name:
            changes["name"] = {"from": auth.workspace.name, "to": cleaned_name}
            auth.workspace.name = cleaned_name

    if payload.account_type is not None and payload.account_type != auth.workspace.account_type:
        if auth.role != "owner":
            await record_audit_event(
                db,
                action="workspace.account_type_change.denied",
                resource_type="workspace",
                resource_id=str(auth.workspace.id),
                workspace_id=auth.workspace.id,
                actor_user_id=auth.user.id,
                status="denied",
                request=request,
            )
            await db.commit()
            raise AuthorizationError("Only a workspace owner can change the account type.")
        changes["account_type"] = {
            "from": auth.workspace.account_type,
            "to": payload.account_type,
        }
        auth.workspace.account_type = payload.account_type

    await record_audit_event(
        db,
        action="workspace.updated",
        resource_type="workspace",
        resource_id=str(auth.workspace.id),
        workspace_id=auth.workspace.id,
        actor_user_id=auth.user.id,
        status="success",
        request=request,
        details=changes,
    )
    await db.commit()
    await db.refresh(auth.workspace)
    return WorkspaceSummary.model_validate(auth.workspace)


@router.get(
    "/members",
    response_model=list[WorkspaceMemberItem],
    summary="List workspace members and RBAC roles",
)
async def list_workspace_members(
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> list[WorkspaceMemberItem]:
    """Return all members belonging to the active workspace."""
    rows = (
        await db.execute(
            select(WorkspaceMember, User)
            .join(User, WorkspaceMember.user_id == User.id)
            .where(WorkspaceMember.workspace_id == auth.workspace.id)
            .order_by(WorkspaceMember.joined_at.asc())
        )
    ).all()
    items = [
        WorkspaceMemberItem(
            id=member.id,
            user_id=user.id,
            email=user.email,
            full_name=user.full_name,
            role=member.role,  # type: ignore[arg-type]
            is_active=user.is_active,
            joined_at=ensure_utc(member.joined_at),
            last_login_at=ensure_utc(user.last_login_at) if user.last_login_at else None,
        )
        for member, user in rows
    ]
    return sorted(items, key=lambda item: ROLE_HIERARCHY.get(item.role, 0), reverse=True)


@router.post(
    "/members",
    response_model=WorkspaceMemberItem,
    status_code=status.HTTP_201_CREATED,
    summary="Add an existing registered user to the workspace",
)
async def add_workspace_member(
    payload: MemberAddRequest,
    request: Request,
    auth: AuthContext = Depends(require_role("admin")),
    db: AsyncSession = Depends(get_db),
) -> WorkspaceMemberItem:
    """Assign a registered user to the workspace with a specific RBAC role."""
    if payload.role == "admin" and auth.role != "owner":
        await record_audit_event(
            db,
            action="workspace.member_add.denied",
            resource_type="workspace_member",
            workspace_id=auth.workspace.id,
            actor_user_id=auth.user.id,
            status="denied",
            request=request,
            details={"reason": "admin_cannot_assign_admin_role"},
        )
        await db.commit()
        raise AuthorizationError("Only a workspace owner can add another administrator.")

    normalized_email = payload.email.strip().lower()
    target_user = await db.scalar(select(User).where(User.email == normalized_email))
    if target_user is None:
        raise ResourceNotFoundError(
            f"No registered ShadowTrace user found for '{normalized_email}'. Ask them to register first."
        )

    existing = await db.scalar(
        select(WorkspaceMember).where(
            WorkspaceMember.workspace_id == auth.workspace.id,
            WorkspaceMember.user_id == target_user.id,
        )
    )
    if existing is not None:
        raise ResourceConflictError("This user is already a member of the workspace.")

    member = WorkspaceMember(
        workspace_id=auth.workspace.id,
        user_id=target_user.id,
        role=payload.role,
        joined_at=datetime.now(UTC),
    )
    db.add(member)
    await db.flush()

    await record_audit_event(
        db,
        action="workspace.member_added",
        resource_type="workspace_member",
        resource_id=str(member.id),
        workspace_id=auth.workspace.id,
        actor_user_id=auth.user.id,
        status="success",
        request=request,
        details={"target_email": target_user.email, "role": payload.role},
    )
    await db.commit()
    await db.refresh(member)

    return WorkspaceMemberItem(
        id=member.id,
        user_id=target_user.id,
        email=target_user.email,
        full_name=target_user.full_name,
        role=member.role,  # type: ignore[arg-type]
        is_active=target_user.is_active,
        joined_at=ensure_utc(member.joined_at),
        last_login_at=ensure_utc(target_user.last_login_at) if target_user.last_login_at else None,
    )


@router.patch(
    "/members/{member_id}",
    response_model=WorkspaceMemberItem,
    summary="Update a workspace member's RBAC role",
)
async def update_workspace_member(
    member_id: uuid.UUID,
    payload: MemberUpdateRequest,
    request: Request,
    auth: AuthContext = Depends(require_role("admin")),
    db: AsyncSession = Depends(get_db),
) -> WorkspaceMemberItem:
    """Update a member's role with owner-privilege and last-owner safeguards."""
    row = (
        await db.execute(
            select(WorkspaceMember, User)
            .join(User, WorkspaceMember.user_id == User.id)
            .where(
                WorkspaceMember.id == member_id,
                WorkspaceMember.workspace_id == auth.workspace.id,
            )
        )
    ).first()
    if row is None:
        raise ResourceNotFoundError("Workspace member not found.")

    member, target_user = row
    if auth.role != "owner" and (
        member.role in {"owner", "admin"} or payload.role in {"owner", "admin"}
    ):
        await record_audit_event(
            db,
            action="workspace.member_update.denied",
            resource_type="workspace_member",
            resource_id=str(member.id),
            workspace_id=auth.workspace.id,
            actor_user_id=auth.user.id,
            status="denied",
            request=request,
            details={"current_role": member.role, "requested_role": payload.role},
        )
        await db.commit()
        raise AuthorizationError("Only a workspace owner can modify owner or admin privileges.")

    if member.role == "owner" and payload.role != "owner":
        if await _count_workspace_owners(db, auth.workspace.id) <= 1:
            raise BadRequestError("Cannot demote the sole remaining workspace owner.")

    previous_role = member.role
    member.role = payload.role

    await record_audit_event(
        db,
        action="workspace.member_role_updated",
        resource_type="workspace_member",
        resource_id=str(member.id),
        workspace_id=auth.workspace.id,
        actor_user_id=auth.user.id,
        status="success",
        request=request,
        details={
            "target_email": target_user.email,
            "from_role": previous_role,
            "to_role": payload.role,
        },
    )
    await db.commit()
    await db.refresh(member)

    return WorkspaceMemberItem(
        id=member.id,
        user_id=target_user.id,
        email=target_user.email,
        full_name=target_user.full_name,
        role=member.role,  # type: ignore[arg-type]
        is_active=target_user.is_active,
        joined_at=ensure_utc(member.joined_at),
        last_login_at=ensure_utc(target_user.last_login_at) if target_user.last_login_at else None,
    )


@router.delete(
    "/members/{member_id}",
    response_model=MessageResponse,
    summary="Remove a member from the workspace",
)
async def remove_workspace_member(
    member_id: uuid.UUID,
    request: Request,
    auth: AuthContext = Depends(require_role("admin")),
    db: AsyncSession = Depends(get_db),
) -> MessageResponse:
    """Remove a member from the active workspace while preserving the last owner."""
    row = (
        await db.execute(
            select(WorkspaceMember, User)
            .join(User, WorkspaceMember.user_id == User.id)
            .where(
                WorkspaceMember.id == member_id,
                WorkspaceMember.workspace_id == auth.workspace.id,
            )
        )
    ).first()
    if row is None:
        raise ResourceNotFoundError("Workspace member not found.")

    member, target_user = row
    if auth.role != "owner" and member.role in {"owner", "admin"}:
        await record_audit_event(
            db,
            action="workspace.member_remove.denied",
            resource_type="workspace_member",
            resource_id=str(member.id),
            workspace_id=auth.workspace.id,
            actor_user_id=auth.user.id,
            status="denied",
            request=request,
            details={"target_role": member.role},
        )
        await db.commit()
        raise AuthorizationError("Only a workspace owner can remove an owner or administrator.")

    if member.role == "owner" and await _count_workspace_owners(db, auth.workspace.id) <= 1:
        raise BadRequestError("Cannot remove the sole remaining workspace owner.")

    await db.delete(member)
    await record_audit_event(
        db,
        action="workspace.member_removed",
        resource_type="workspace_member",
        resource_id=str(member.id),
        workspace_id=auth.workspace.id,
        actor_user_id=auth.user.id,
        status="success",
        request=request,
        details={"target_email": target_user.email, "removed_role": member.role},
    )
    await db.commit()
    return MessageResponse(message=f"Removed {target_user.email} from workspace.")


def _build_audit_filters(
    workspace_id: uuid.UUID,
    *,
    action: str | None,
    event_status: str | None,
    resource_type: str | None,
    actor: str | None,
    date_from: datetime | None,
    date_to: datetime | None,
) -> list:
    filters = [AuditLog.workspace_id == workspace_id]
    if action and action.strip():
        filters.append(AuditLog.action.ilike(f"%{action.strip()}%"))
    if event_status is not None:
        filters.append(AuditLog.status == event_status)
    if resource_type and resource_type.strip():
        filters.append(AuditLog.resource_type.ilike(f"%{resource_type.strip()}%"))
    if actor and actor.strip():
        filters.append(User.email.ilike(f"%{actor.strip()}%"))
    if date_from is not None:
        filters.append(AuditLog.created_at >= ensure_utc(date_from))
    if date_to is not None:
        filters.append(AuditLog.created_at <= ensure_utc(date_to))
    return filters


@router.get(
    "/audit-logs",
    response_model=AuditLogListResponse,
    summary="Query workspace security audit logs (owner/admin only)",
)
async def get_audit_logs(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    action: str | None = Query(default=None, max_length=100),
    event_status: Literal["success", "failure", "denied"] | None = Query(
        default=None, alias="status"
    ),
    resource_type: str | None = Query(default=None, max_length=64),
    actor: str | None = Query(default=None, max_length=120),
    date_from: datetime | None = Query(default=None),
    date_to: datetime | None = Query(default=None),
    auth: AuthContext = Depends(require_role("admin")),
    db: AsyncSession = Depends(get_db),
) -> AuditLogListResponse:
    """Return paginated, workspace-isolated append-only audit events."""
    filters = _build_audit_filters(
        auth.workspace.id,
        action=action,
        event_status=event_status,
        resource_type=resource_type,
        actor=actor,
        date_from=date_from,
        date_to=date_to,
    )

    total_items = int(
        (
            await db.scalar(
                select(func.count(AuditLog.id))
                .select_from(AuditLog)
                .outerjoin(User, AuditLog.actor_user_id == User.id)
                .where(*filters)
            )
        )
        or 0
    )
    total_pages = math.ceil(total_items / page_size) if total_items > 0 else 0
    offset = (page - 1) * page_size

    rows = (
        await db.execute(
            select(AuditLog, User.email)
            .outerjoin(User, AuditLog.actor_user_id == User.id)
            .where(*filters)
            .order_by(AuditLog.created_at.desc())
            .offset(offset)
            .limit(page_size)
        )
    ).all()

    items = [
        AuditLogItem(
            id=log.id,
            workspace_id=log.workspace_id,
            actor_user_id=log.actor_user_id,
            actor_email=actor_email,
            action=log.action,
            resource_type=log.resource_type,
            resource_id=log.resource_id,
            ip_address=log.ip_address,
            user_agent=log.user_agent,
            status=log.status,  # type: ignore[arg-type]
            details=log.details or {},
            created_at=ensure_utc(log.created_at),
        )
        for log, actor_email in rows
    ]

    return AuditLogListResponse(
        items=items,
        pagination=PaginationMeta(
            page=page,
            page_size=page_size,
            total_items=total_items,
            total_pages=total_pages,
        ),
    )


@router.get(
    "/audit-logs/export",
    summary="Export workspace security audit logs as formula-safe CSV, JSON, or PDF (owner/admin only)",
)
async def export_audit_logs(
    request: Request,
    format: Literal["csv", "json", "pdf"] = Query(default="csv"),
    action: str | None = Query(default=None, max_length=100),
    event_status: Literal["success", "failure", "denied"] | None = Query(
        default=None, alias="status"
    ),
    resource_type: str | None = Query(default=None, max_length=64),
    actor: str | None = Query(default=None, max_length=120),
    date_from: datetime | None = Query(default=None),
    date_to: datetime | None = Query(default=None),
    auth: AuthContext = Depends(require_role("admin")),
    db: AsyncSession = Depends(get_db),
) -> Response:
    """Export filtered workspace audit logs with spreadsheet formula neutralization or PDF."""
    filters = _build_audit_filters(
        auth.workspace.id,
        action=action,
        event_status=event_status,
        resource_type=resource_type,
        actor=actor,
        date_from=date_from,
        date_to=date_to,
    )

    rows = (
        await db.execute(
            select(AuditLog, User.email)
            .outerjoin(User, AuditLog.actor_user_id == User.id)
            .where(*filters)
            .order_by(AuditLog.created_at.desc())
            .limit(5000)
        )
    ).all()

    await record_audit_event(
        db,
        action="audit_log.exported",
        resource_type="audit_log",
        workspace_id=auth.workspace.id,
        actor_user_id=auth.user.id,
        status="success",
        request=request,
        details={"format": format, "count": len(rows)},
    )
    await db.commit()

    if format == "pdf":
        pdf_bytes = generate_tabular_pdf_bytes(
            title=f"ShadowTrace Security Audit Ledger — {auth.workspace.name}",
            subtitle=(
                f"Exported by {auth.user.email} · {len(rows)} event(s) · "
                f"{datetime.now(UTC).strftime('%Y-%m-%d %H:%M UTC')}"
            ),
            headers=["Timestamp (UTC)", "Action", "Actor", "Resource", "Status", "IP"],
            rows=[
                [
                    ensure_utc(log.created_at).strftime("%Y-%m-%d %H:%M:%S"),
                    log.action,
                    actor_email or "system",
                    log.resource_type,
                    log.status.upper(),
                    log.ip_address or "—",
                ]
                for log, actor_email in rows[:250]
            ],
            col_widths_mm=[34, 40, 42, 26, 18, 22],
        )
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": 'attachment; filename="shadowtrace-audit-logs.pdf"'},
        )

    if format == "json":
        payload = [
            {
                "id": str(log.id),
                "created_at": ensure_utc(log.created_at).isoformat(),
                "actor_email": actor_email or "system",
                "action": log.action,
                "resource_type": log.resource_type,
                "resource_id": log.resource_id,
                "status": log.status,
                "ip_address": log.ip_address,
                "details": log.details or {},
            }
            for log, actor_email in rows
        ]
        return Response(
            content=json.dumps(payload, indent=2),
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="shadowtrace-audit-logs.json"'},
        )

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "timestamp",
            "actor_email",
            "action",
            "resource_type",
            "resource_id",
            "status",
            "ip_address",
            "details",
        ]
    )
    for log, actor_email in rows:
        writer.writerow(
            [
                sanitize_csv_cell(ensure_utc(log.created_at).isoformat()),
                sanitize_csv_cell(actor_email or "system"),
                sanitize_csv_cell(log.action),
                sanitize_csv_cell(log.resource_type),
                sanitize_csv_cell(log.resource_id or ""),
                sanitize_csv_cell(log.status),
                sanitize_csv_cell(log.ip_address or ""),
                sanitize_csv_cell(json.dumps(log.details or {})),
            ]
        )

    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="shadowtrace-audit-logs.csv"'},
    )
