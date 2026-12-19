"""Authentication, JWT rotation, workspace switching, and session endpoints."""

import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Query, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthContext, get_app_settings, get_current_auth, get_db
from app.core.auth import (
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    hash_refresh_token,
    validate_password_strength,
    verify_password,
)
from app.core.config import Settings
from app.core.exceptions import AuthenticationError, AuthorizationError, BadRequestError
from app.models.auth import UserSession
from app.schemas.auth import (
    AuthResponse,
    ChangePasswordRequest,
    LoginRequest,
    LogoutRequest,
    MessageResponse,
    RefreshTokenRequest,
    RegisterRequest,
    SessionsListResponse,
    SwitchWorkspaceRequest,
    UpdateProfileRequest,
    UserMeResponse,
    UserSummary,
    WorkspaceMembershipSummary,
    WorkspaceSummary,
)
from app.services.audit import record_audit_event
from app.services.auth_service import (
    build_auth_response,
    ensure_utc,
    fetch_user_memberships,
    list_user_sessions,
    login_user,
    register_user,
    revoke_all_sessions,
    revoke_session_by_id,
    rotate_refresh_token,
)

router = APIRouter(prefix="/auth", tags=["Authentication & Sessions"])
_optional_bearer = HTTPBearer(auto_error=False)


@router.post(
    "/register",
    response_model=AuthResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new user and owner workspace",
)
async def register(
    payload: RegisterRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> AuthResponse:
    """Create a user with Argon2id password hashing and provision their workspace."""
    return await register_user(db, payload=payload, settings=settings, request=request)


@router.post(
    "/login",
    response_model=AuthResponse,
    summary="Authenticate user credentials and open session",
)
async def login(
    payload: LoginRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> AuthResponse:
    """Verify credentials via Argon2id and return JWT access + refresh tokens."""
    return await login_user(db, payload=payload, settings=settings, request=request)


@router.post(
    "/refresh",
    response_model=AuthResponse,
    summary="Rotate refresh token and issue fresh access token",
)
async def refresh_tokens(
    payload: RefreshTokenRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> AuthResponse:
    """Validate and rotate a refresh token with replay detection."""
    return await rotate_refresh_token(
        db,
        raw_refresh_token=payload.refresh_token,
        settings=settings,
        request=request,
    )


@router.post(
    "/logout",
    response_model=MessageResponse,
    summary="Revoke current authentication session",
)
async def logout(
    request: Request,
    payload: LogoutRequest | None = None,
    credentials: HTTPAuthorizationCredentials | None = Depends(_optional_bearer),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> MessageResponse:
    """Revoke the active session identified by Bearer token or refresh token."""
    session_id: uuid.UUID | None = None
    user_id: uuid.UUID | None = None
    workspace_id: uuid.UUID | None = None

    if credentials and credentials.scheme.lower() == "bearer":
        decoded = decode_token(credentials.credentials, expected_type="access", settings=settings)
        session_id = uuid.UUID(str(decoded["sid"]))
        user_id = uuid.UUID(str(decoded["sub"]))
        workspace_id = uuid.UUID(str(decoded["wid"]))
    elif payload and payload.refresh_token:
        decoded = decode_token(payload.refresh_token, expected_type="refresh", settings=settings)
        session_id = uuid.UUID(str(decoded["sid"]))
        user_id = uuid.UUID(str(decoded["sub"]))
        workspace_id = uuid.UUID(str(decoded["wid"]))
    else:
        raise AuthenticationError("Provide a Bearer access token or refresh_token to sign out.")

    session = await db.scalar(
        select(UserSession).where(UserSession.id == session_id, UserSession.user_id == user_id)
    )
    if session is not None and session.revoked_at is None:
        session.revoked_at = datetime.now(UTC)

    await record_audit_event(
        db,
        action="auth.logout",
        resource_type="user_session",
        resource_id=str(session_id),
        workspace_id=workspace_id,
        actor_user_id=user_id,
        status="success",
        request=request,
    )
    await db.commit()
    return MessageResponse(message="Signed out and revoked session.")


@router.post(
    "/logout-all",
    response_model=MessageResponse,
    summary="Revoke all active user sessions",
)
async def logout_all(
    request: Request,
    keep_current: bool = Query(default=False),
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> MessageResponse:
    """Revoke all active sessions for the signed-in user (optionally keeping current)."""
    revoked_count = await revoke_all_sessions(
        db,
        user_id=auth.user.id,
        workspace_id=auth.workspace.id,
        exclude_session_id=auth.session.id if keep_current else None,
        request=request,
    )
    return MessageResponse(message=f"Revoked {revoked_count} active session(s).")


@router.get(
    "/me",
    response_model=UserMeResponse,
    summary="Retrieve authenticated user profile and active workspace",
)
async def get_me(
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> UserMeResponse:
    """Return user identity, active workspace context, and all workspace memberships."""
    memberships = await fetch_user_memberships(db, auth.user.id)
    return UserMeResponse(
        user=UserSummary.model_validate(auth.user),
        active_workspace=WorkspaceSummary.model_validate(auth.workspace),
        active_role=auth.role,
        workspaces=[
            WorkspaceMembershipSummary(
                workspace=WorkspaceSummary.model_validate(ws),
                role=member.role,  # type: ignore[arg-type]
                joined_at=ensure_utc(member.joined_at),
            )
            for member, ws in memberships
        ],
    )


@router.patch(
    "/me",
    response_model=UserMeResponse,
    summary="Update authenticated user profile",
)
async def update_me(
    payload: UpdateProfileRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> UserMeResponse:
    """Update the authenticated user's display name with audit logging."""
    cleaned_name = payload.full_name.strip()
    if len(cleaned_name) < 2:
        raise BadRequestError("Full name must contain at least 2 non-whitespace characters.")

    auth.user.full_name = cleaned_name
    await record_audit_event(
        db,
        action="auth.profile_update",
        status="success",
        actor_user_id=auth.user.id,
        workspace_id=auth.workspace.id,
        resource_type="user",
        resource_id=str(auth.user.id),
        details={"full_name": cleaned_name},
        request=request,
    )
    await db.commit()
    await db.refresh(auth.user)

    memberships = await fetch_user_memberships(db, auth.user.id)
    return UserMeResponse(
        user=UserSummary.model_validate(auth.user),
        active_workspace=WorkspaceSummary.model_validate(auth.workspace),
        active_role=auth.role,
        workspaces=[
            WorkspaceMembershipSummary(
                workspace=WorkspaceSummary.model_validate(ws),
                role=member.role,  # type: ignore[arg-type]
                joined_at=ensure_utc(member.joined_at),
            )
            for member, ws in memberships
        ],
    )


@router.post(
    "/switch-workspace",
    response_model=AuthResponse,
    summary="Switch active workspace and rotate tokens",
)
async def switch_workspace(
    payload: SwitchWorkspaceRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> AuthResponse:
    """Re-scope the active session to another workspace the user belongs to."""
    memberships = await fetch_user_memberships(db, auth.user.id)
    target = next(
        ((m, ws) for m, ws in memberships if ws.id == payload.workspace_id),
        None,
    )
    if target is None:
        await record_audit_event(
            db,
            action="auth.workspace_switch.denied",
            resource_type="workspace",
            resource_id=str(payload.workspace_id),
            workspace_id=auth.workspace.id,
            actor_user_id=auth.user.id,
            status="denied",
            request=request,
        )
        await db.commit()
        raise AuthorizationError("You are not a member of the requested workspace.")

    target_member, target_workspace = target
    new_jti = uuid.uuid4().hex
    new_refresh_token, new_expires_at = create_refresh_token(
        user_id=auth.user.id,
        session_id=auth.session.id,
        workspace_id=target_workspace.id,
        jti=new_jti,
        settings=settings,
    )
    new_access_token, expires_in = create_access_token(
        user_id=auth.user.id,
        session_id=auth.session.id,
        workspace_id=target_workspace.id,
        settings=settings,
    )
    auth.session.jti = new_jti
    auth.session.refresh_token_hash = hash_refresh_token(new_refresh_token, settings)
    auth.session.expires_at = new_expires_at

    await record_audit_event(
        db,
        action="auth.workspace_switched",
        resource_type="workspace",
        resource_id=str(target_workspace.id),
        workspace_id=target_workspace.id,
        actor_user_id=auth.user.id,
        status="success",
        request=request,
        details={"role": target_member.role},
    )
    await db.commit()

    return build_auth_response(
        user=auth.user,
        active_workspace=target_workspace,
        active_role=target_member.role,
        memberships=memberships,
        access_token=new_access_token,
        refresh_token=new_refresh_token,
        expires_in=expires_in,
    )


@router.get(
    "/sessions",
    response_model=SessionsListResponse,
    summary="List active and historical authentication sessions",
)
async def get_sessions(
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> SessionsListResponse:
    """Return user's tracked sessions without exposing token secrets."""
    sessions = await list_user_sessions(
        db,
        user_id=auth.user.id,
        current_session_id=auth.session.id,
    )
    return SessionsListResponse(sessions=sessions)


@router.delete(
    "/sessions/{session_id}",
    response_model=MessageResponse,
    summary="Revoke a specific session",
)
async def delete_session(
    session_id: uuid.UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> MessageResponse:
    """Immediately revoke a user session by ID."""
    await revoke_session_by_id(
        db,
        user_id=auth.user.id,
        target_session_id=session_id,
        workspace_id=auth.workspace.id,
        request=request,
    )
    return MessageResponse(message="Session revoked.")


@router.post(
    "/change-password",
    response_model=MessageResponse,
    summary="Change account password and revoke other sessions",
)
async def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> MessageResponse:
    """Verify current password, enforce complexity policy, update hash, and revoke other sessions."""
    valid, _ = verify_password(payload.current_password, auth.user.password_hash)
    if not valid:
        await record_audit_event(
            db,
            action="auth.password_change.failed",
            resource_type="user",
            resource_id=str(auth.user.id),
            workspace_id=auth.workspace.id,
            actor_user_id=auth.user.id,
            status="failure",
            request=request,
        )
        await db.commit()
        raise AuthenticationError("Current password is incorrect.")

    if payload.current_password == payload.new_password:
        raise BadRequestError("New password must differ from your current password.")

    validate_password_strength(payload.new_password)
    auth.user.password_hash = hash_password(payload.new_password)
    await db.flush()

    revoked_others = await revoke_all_sessions(
        db,
        user_id=auth.user.id,
        workspace_id=auth.workspace.id,
        exclude_session_id=auth.session.id,
        request=request,
    )
    await record_audit_event(
        db,
        action="auth.password_changed",
        resource_type="user",
        resource_id=str(auth.user.id),
        workspace_id=auth.workspace.id,
        actor_user_id=auth.user.id,
        status="success",
        request=request,
        details={"revoked_other_sessions": revoked_others},
    )
    await db.commit()
    return MessageResponse(
        message=f"Password updated successfully. Revoked {revoked_others} other session(s)."
    )
