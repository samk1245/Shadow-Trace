"""Authentication, session lifecycle, JWT rotation, and workspace switching service."""

import re
import uuid
from datetime import UTC, datetime

from fastapi import Request
from sqlalchemy import Select, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import (
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    hash_refresh_token,
    validate_password_strength,
    verify_password,
    verify_refresh_token_hash,
)
from app.core.config import Settings
from app.core.exceptions import (
    AuthenticationError,
    AuthorizationError,
    ResourceConflictError,
    ResourceNotFoundError,
)
from app.core.rbac import ROLE_HIERARCHY, derive_device_label
from app.models.auth import User, UserSession, Workspace, WorkspaceMember
from app.schemas.auth import (
    AuthResponse,
    LoginRequest,
    RegisterRequest,
    SessionItem,
    TokenBundle,
    UserSummary,
    WorkspaceMembershipSummary,
    WorkspaceSummary,
)
from app.services.audit import extract_client_ip, extract_user_agent, record_audit_event

_SLUG_CLEAN_RE = re.compile(r"[^a-z0-9]+")


def ensure_utc(dt: datetime) -> datetime:
    """Normalize naive SQLite timestamps or offset datetimes into UTC-aware datetimes."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _normalize_email(email: str) -> str:
    return email.strip().lower()


async def _generate_unique_slug(db: AsyncSession, raw_name: str) -> str:
    base = _SLUG_CLEAN_RE.sub("-", raw_name.lower()).strip("-")[:100] or "workspace"
    candidate = base
    exists = await db.scalar(select(Workspace.id).where(Workspace.slug == candidate))
    if exists is None:
        return candidate
    for _ in range(5):
        suffixed = f"{base[:120]}-{uuid.uuid4().hex[:6]}"
        taken = await db.scalar(select(Workspace.id).where(Workspace.slug == suffixed))
        if taken is None:
            return suffixed
    return f"ws-{uuid.uuid4().hex[:16]}"


async def fetch_user_memberships(
    db: AsyncSession, user_id: uuid.UUID
) -> list[tuple[WorkspaceMember, Workspace]]:
    """Return all workspace memberships for a user, ordered highest-role first."""
    stmt: Select[tuple[WorkspaceMember, Workspace]] = (
        select(WorkspaceMember, Workspace)
        .join(Workspace, WorkspaceMember.workspace_id == Workspace.id)
        .where(WorkspaceMember.user_id == user_id)
        .order_by(WorkspaceMember.joined_at.asc())
    )
    rows = (await db.execute(stmt)).all()
    return sorted(
        [(member, workspace) for member, workspace in rows],
        key=lambda item: ROLE_HIERARCHY.get(item[0].role, 0),
        reverse=True,
    )


def build_auth_response(
    *,
    user: User,
    active_workspace: Workspace,
    active_role: str,
    memberships: list[tuple[WorkspaceMember, Workspace]],
    access_token: str,
    refresh_token: str,
    expires_in: int,
) -> AuthResponse:
    """Assemble standardized AuthResponse with user, workspace list, and token pair."""
    return AuthResponse(
        user=UserSummary.model_validate(user),
        active_workspace=WorkspaceSummary.model_validate(active_workspace),
        active_role=active_role,  # type: ignore[arg-type]
        workspaces=[
            WorkspaceMembershipSummary(
                workspace=WorkspaceSummary.model_validate(ws),
                role=member.role,  # type: ignore[arg-type]
                joined_at=ensure_utc(member.joined_at),
            )
            for member, ws in memberships
        ],
        tokens=TokenBundle(
            access_token=access_token,
            refresh_token=refresh_token,
            expires_in=expires_in,
        ),
    )


async def _issue_session_and_tokens(
    db: AsyncSession,
    *,
    user: User,
    workspace: Workspace,
    settings: Settings,
    request: Request | None,
) -> tuple[UserSession, str, str, int]:
    session_id = uuid.uuid4()
    jti = uuid.uuid4().hex
    refresh_token, refresh_expires_at = create_refresh_token(
        user_id=user.id,
        session_id=session_id,
        workspace_id=workspace.id,
        jti=jti,
        settings=settings,
    )
    access_token, expires_in = create_access_token(
        user_id=user.id,
        session_id=session_id,
        workspace_id=workspace.id,
        settings=settings,
    )
    user_agent = extract_user_agent(request)
    session = UserSession(
        id=session_id,
        user_id=user.id,
        jti=jti,
        refresh_token_hash=hash_refresh_token(refresh_token, settings),
        ip_address=extract_client_ip(request),
        user_agent=user_agent,
        device_label=derive_device_label(user_agent),
        expires_at=refresh_expires_at,
    )
    db.add(session)
    return session, access_token, refresh_token, expires_in


async def register_user(
    db: AsyncSession,
    *,
    payload: RegisterRequest,
    settings: Settings,
    request: Request | None,
) -> AuthResponse:
    """Register a new user, provision their initial owner workspace, and open a session."""
    normalized_email = _normalize_email(payload.email)
    validate_password_strength(payload.password)

    existing = await db.scalar(select(User).where(User.email == normalized_email))
    if existing is not None:
        await record_audit_event(
            db,
            action="auth.register.conflict",
            resource_type="user",
            status="failure",
            request=request,
            details={"email": normalized_email},
        )
        await db.commit()
        raise ResourceConflictError("An account with this email already exists.")

    clean_name = payload.full_name.strip()
    if len(clean_name) < 2:
        raise ResourceConflictError("Full name must contain at least 2 characters.")

    workspace_title = (
        payload.workspace_name.strip()
        if payload.workspace_name and payload.workspace_name.strip()
        else f"{clean_name.split()[0]}'s Workspace"
    )

    now = datetime.now(UTC)
    user = User(
        email=normalized_email,
        full_name=clean_name,
        password_hash=hash_password(payload.password),
        is_active=True,
        is_verified=False,
        last_login_at=now,
    )
    workspace = Workspace(
        name=workspace_title[:120],
        slug=await _generate_unique_slug(db, workspace_title),
        account_type=payload.account_type,
    )
    db.add(user)
    db.add(workspace)
    await db.flush()

    membership = WorkspaceMember(
        workspace_id=workspace.id,
        user_id=user.id,
        role="owner",
        joined_at=now,
    )
    db.add(membership)

    session, access_token, refresh_token, expires_in = await _issue_session_and_tokens(
        db,
        user=user,
        workspace=workspace,
        settings=settings,
        request=request,
    )
    await db.flush()

    await record_audit_event(
        db,
        action="auth.register",
        resource_type="user",
        resource_id=str(user.id),
        workspace_id=workspace.id,
        actor_user_id=user.id,
        status="success",
        request=request,
        details={
            "account_type": workspace.account_type,
            "session_id": str(session.id),
        },
    )
    await db.commit()
    await db.refresh(user)
    await db.refresh(workspace)
    await db.refresh(membership)

    return build_auth_response(
        user=user,
        active_workspace=workspace,
        active_role=membership.role,
        memberships=[(membership, workspace)],
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in=expires_in,
    )


async def login_user(
    db: AsyncSession,
    *,
    payload: LoginRequest,
    settings: Settings,
    request: Request | None,
) -> AuthResponse:
    """Authenticate credentials with Argon2id, rehash if needed, and issue JWT pair."""
    normalized_email = _normalize_email(payload.email)
    user = await db.scalar(select(User).where(User.email == normalized_email))

    if user is None:
        await record_audit_event(
            db,
            action="auth.login.failed",
            resource_type="user",
            status="failure",
            request=request,
            details={"email": normalized_email, "reason": "unknown_account"},
        )
        await db.commit()
        raise AuthenticationError("Invalid email or password.")

    valid, needs_rehash = verify_password(payload.password, user.password_hash)
    if not valid:
        await record_audit_event(
            db,
            action="auth.login.failed",
            resource_type="user",
            resource_id=str(user.id),
            actor_user_id=user.id,
            status="failure",
            request=request,
            details={"reason": "invalid_password"},
        )
        await db.commit()
        raise AuthenticationError("Invalid email or password.")

    if not user.is_active:
        await record_audit_event(
            db,
            action="auth.login.denied",
            resource_type="user",
            resource_id=str(user.id),
            actor_user_id=user.id,
            status="denied",
            request=request,
            details={"reason": "inactive_user"},
        )
        await db.commit()
        raise AuthorizationError("This account has been deactivated.")

    memberships = await fetch_user_memberships(db, user.id)
    if not memberships:
        await record_audit_event(
            db,
            action="auth.login.denied",
            resource_type="user",
            resource_id=str(user.id),
            actor_user_id=user.id,
            status="denied",
            request=request,
            details={"reason": "no_workspace_membership"},
        )
        await db.commit()
        raise AuthorizationError("No active workspace membership exists for this account.")

    active_membership, active_workspace = memberships[0]
    if needs_rehash:
        user.password_hash = hash_password(payload.password)
    user.last_login_at = datetime.now(UTC)

    session, access_token, refresh_token, expires_in = await _issue_session_and_tokens(
        db,
        user=user,
        workspace=active_workspace,
        settings=settings,
        request=request,
    )
    await db.flush()

    await record_audit_event(
        db,
        action="auth.login",
        resource_type="user_session",
        resource_id=str(session.id),
        workspace_id=active_workspace.id,
        actor_user_id=user.id,
        status="success",
        request=request,
        details={"role": active_membership.role},
    )
    await db.commit()
    await db.refresh(user)

    return build_auth_response(
        user=user,
        active_workspace=active_workspace,
        active_role=active_membership.role,
        memberships=memberships,
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in=expires_in,
    )


async def rotate_refresh_token(
    db: AsyncSession,
    *,
    raw_refresh_token: str,
    settings: Settings,
    request: Request | None,
) -> AuthResponse:
    """Rotate refresh token with strict replay/reuse detection."""
    payload = decode_token(raw_refresh_token, expected_type="refresh", settings=settings)
    try:
        user_id = uuid.UUID(str(payload["sub"]))
        session_id = uuid.UUID(str(payload["sid"]))
        token_workspace_id = uuid.UUID(str(payload["wid"]))
        token_jti = str(payload["jti"])
    except (ValueError, KeyError) as exc:
        raise AuthenticationError("Malformed authentication token claims.") from exc

    session = await db.scalar(
        select(UserSession).where(
            UserSession.id == session_id,
            UserSession.user_id == user_id,
        )
    )
    now = datetime.now(UTC)
    if session is None or session.revoked_at is not None or ensure_utc(session.expires_at) <= now:
        await record_audit_event(
            db,
            action="auth.refresh.denied",
            resource_type="user_session",
            resource_id=str(session_id),
            actor_user_id=user_id,
            status="denied",
            request=request,
            details={"reason": "session_missing_revoked_or_expired"},
        )
        await db.commit()
        raise AuthenticationError("Refresh session is no longer active.")

    # Replay detection: valid JWT for an active session whose jti/hash was already rotated.
    if session.jti != token_jti or not verify_refresh_token_hash(
        raw_refresh_token, session.refresh_token_hash, settings
    ):
        session.revoked_at = now
        await record_audit_event(
            db,
            action="auth.refresh.reuse_detected",
            resource_type="user_session",
            resource_id=str(session.id),
            actor_user_id=user_id,
            status="denied",
            request=request,
            details={"reason": "refresh_token_replay_suspected"},
        )
        await db.commit()
        raise AuthenticationError(
            "Refresh token reuse detected. Session has been revoked for security."
        )

    user = await db.scalar(select(User).where(User.id == user_id, User.is_active.is_(True)))
    if user is None:
        raise AuthenticationError("User account is inactive or missing.")

    memberships = await fetch_user_memberships(db, user.id)
    if not memberships:
        raise AuthorizationError("No active workspace membership exists for this account.")

    selected = next(
        ((m, ws) for m, ws in memberships if ws.id == token_workspace_id),
        memberships[0],
    )
    active_membership, active_workspace = selected

    new_jti = uuid.uuid4().hex
    new_refresh_token, new_expires_at = create_refresh_token(
        user_id=user.id,
        session_id=session.id,
        workspace_id=active_workspace.id,
        jti=new_jti,
        settings=settings,
    )
    new_access_token, expires_in = create_access_token(
        user_id=user.id,
        session_id=session.id,
        workspace_id=active_workspace.id,
        settings=settings,
    )

    session.jti = new_jti
    session.refresh_token_hash = hash_refresh_token(new_refresh_token, settings)
    session.expires_at = new_expires_at
    if client_ip := extract_client_ip(request):
        session.ip_address = client_ip
    if user_agent := extract_user_agent(request):
        session.user_agent = user_agent
        session.device_label = derive_device_label(user_agent)

    await record_audit_event(
        db,
        action="auth.token_refreshed",
        resource_type="user_session",
        resource_id=str(session.id),
        workspace_id=active_workspace.id,
        actor_user_id=user.id,
        status="success",
        request=request,
    )
    await db.commit()

    return build_auth_response(
        user=user,
        active_workspace=active_workspace,
        active_role=active_membership.role,
        memberships=memberships,
        access_token=new_access_token,
        refresh_token=new_refresh_token,
        expires_in=expires_in,
    )


async def list_user_sessions(
    db: AsyncSession,
    *,
    user_id: uuid.UUID,
    current_session_id: uuid.UUID,
) -> list[SessionItem]:
    """Return all sessions for a user ordered newest first."""
    rows = (
        await db.scalars(
            select(UserSession)
            .where(UserSession.user_id == user_id)
            .order_by(UserSession.created_at.desc())
        )
    ).all()
    now = datetime.now(UTC)
    items: list[SessionItem] = []
    for sess in rows:
        exp = ensure_utc(sess.expires_at)
        revoked = ensure_utc(sess.revoked_at) if sess.revoked_at else None
        is_active = revoked is None and exp > now
        items.append(
            SessionItem(
                id=sess.id,
                ip_address=sess.ip_address,
                user_agent=sess.user_agent,
                device_label=sess.device_label,
                is_current=sess.id == current_session_id,
                is_active=is_active,
                created_at=ensure_utc(sess.created_at),
                expires_at=exp,
                revoked_at=revoked,
            )
        )
    return items


async def revoke_session_by_id(
    db: AsyncSession,
    *,
    user_id: uuid.UUID,
    target_session_id: uuid.UUID,
    workspace_id: uuid.UUID,
    request: Request | None,
) -> None:
    """Revoke a specific session owned by the authenticated user."""
    session = await db.scalar(
        select(UserSession).where(
            UserSession.id == target_session_id,
            UserSession.user_id == user_id,
        )
    )
    if session is None:
        raise ResourceNotFoundError("Session not found.")

    if session.revoked_at is None:
        session.revoked_at = datetime.now(UTC)

    await record_audit_event(
        db,
        action="auth.session_revoked",
        resource_type="user_session",
        resource_id=str(session.id),
        workspace_id=workspace_id,
        actor_user_id=user_id,
        status="success",
        request=request,
    )
    await db.commit()


async def revoke_all_sessions(
    db: AsyncSession,
    *,
    user_id: uuid.UUID,
    workspace_id: uuid.UUID,
    exclude_session_id: uuid.UUID | None,
    request: Request | None,
) -> int:
    """Revoke all active sessions for a user (optionally keeping current session)."""
    now = datetime.now(UTC)
    stmt = (
        update(UserSession)
        .where(UserSession.user_id == user_id, UserSession.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    if exclude_session_id is not None:
        stmt = stmt.where(UserSession.id != exclude_session_id)
    result = await db.execute(stmt)
    revoked_count = int(result.rowcount or 0)

    await record_audit_event(
        db,
        action="auth.logout_all",
        resource_type="user_session",
        workspace_id=workspace_id,
        actor_user_id=user_id,
        status="success",
        request=request,
        details={"revoked_count": revoked_count, "kept_current": exclude_session_id is not None},
    )
    await db.commit()
    return revoked_count
