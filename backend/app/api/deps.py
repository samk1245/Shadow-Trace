"""FastAPI dependency providers for DB sessions, auth context, RBAC, and Redis."""

import uuid
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from datetime import UTC, datetime

import redis.asyncio as aioredis
from fastapi import Depends, Header, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import decode_token
from app.core.config import Settings
from app.core.exceptions import AuthenticationError, AuthorizationError, BadRequestError
from app.core.rbac import RoleName, has_minimum_role
from app.db.session import get_db_session_from_factory
from app.models.auth import User, UserSession, Workspace, WorkspaceMember
from app.services.audit import record_audit_event
from app.services.auth_service import ensure_utc

_bearer_scheme = HTTPBearer(auto_error=False)


@dataclass(slots=True)
class AuthContext:
    """Authenticated user, active session, workspace, and RBAC membership context."""

    user: User
    session: UserSession
    workspace: Workspace
    membership: WorkspaceMember
    role: RoleName


def get_app_settings(request: Request) -> Settings:
    """Return the active Settings instance attached to the FastAPI app state."""
    return request.app.state.settings


async def get_db(request: Request) -> AsyncIterator[AsyncSession]:
    """Provide an isolated async SQLAlchemy session for the current request."""
    session_factory = request.app.state.session_factory
    async for session in get_db_session_from_factory(session_factory):
        yield session


async def check_redis_health(settings: Settings) -> tuple[str, str | None]:
    """Check Redis connectivity if REDIS_URL is configured."""
    if not settings.REDIS_URL:
        return "not_configured", "REDIS_URL is not configured; using in-memory fallback."

    client = aioredis.from_url(
        settings.REDIS_URL,
        socket_connect_timeout=1.5,
        socket_timeout=1.5,
    )
    try:
        await client.ping()
        return "healthy", None
    except Exception as exc:
        return "unhealthy", str(exc)
    finally:
        await client.aclose()


async def get_current_auth(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
    x_workspace_id: str | None = Header(default=None, alias="X-Workspace-ID"),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> AuthContext:
    """Authenticate Bearer JWT, verify active session, and resolve workspace membership."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise AuthenticationError("Authentication required. Provide a Bearer access token.")

    payload = decode_token(credentials.credentials, expected_type="access", settings=settings)
    try:
        user_id = uuid.UUID(str(payload["sub"]))
        session_id = uuid.UUID(str(payload["sid"]))
        token_workspace_id = uuid.UUID(str(payload["wid"]))
    except (ValueError, KeyError) as exc:
        raise AuthenticationError("Malformed authentication token claims.") from exc

    user = await db.scalar(select(User).where(User.id == user_id, User.is_active.is_(True)))
    if user is None:
        raise AuthenticationError("User account is inactive or missing.")

    session = await db.scalar(
        select(UserSession).where(
            UserSession.id == session_id,
            UserSession.user_id == user.id,
        )
    )
    now = datetime.now(UTC)
    if session is None or session.revoked_at is not None or ensure_utc(session.expires_at) <= now:
        raise AuthenticationError("Session has been revoked or expired. Please sign in again.")

    target_workspace_id = token_workspace_id
    if x_workspace_id and x_workspace_id.strip():
        try:
            target_workspace_id = uuid.UUID(x_workspace_id.strip())
        except ValueError as exc:
            raise BadRequestError("Invalid X-Workspace-ID header format.") from exc

    row = (
        await db.execute(
            select(WorkspaceMember, Workspace)
            .join(Workspace, WorkspaceMember.workspace_id == Workspace.id)
            .where(
                WorkspaceMember.workspace_id == target_workspace_id,
                WorkspaceMember.user_id == user.id,
            )
        )
    ).first()
    if row is None:
        await record_audit_event(
            db,
            action="workspace.access_denied",
            resource_type="workspace",
            resource_id=str(target_workspace_id),
            actor_user_id=user.id,
            status="denied",
            request=request,
        )
        await db.commit()
        raise AuthorizationError("You do not have access to the requested workspace.")

    membership, workspace = row
    return AuthContext(
        user=user,
        session=session,
        workspace=workspace,
        membership=membership,
        role=membership.role,  # type: ignore[arg-type]
    )


def require_role(minimum_role: RoleName) -> Callable[..., AuthContext]:
    """Build a FastAPI dependency enforcing minimum workspace RBAC role."""

    async def _enforce_role(
        request: Request,
        auth: AuthContext = Depends(get_current_auth),
        db: AsyncSession = Depends(get_db),
    ) -> AuthContext:
        if not has_minimum_role(auth.role, minimum_role):
            await record_audit_event(
                db,
                action="rbac.access_denied",
                resource_type="endpoint",
                resource_id=request.url.path,
                workspace_id=auth.workspace.id,
                actor_user_id=auth.user.id,
                status="denied",
                request=request,
                details={
                    "required_role": minimum_role,
                    "actual_role": auth.role,
                    "method": request.method,
                },
            )
            await db.commit()
            raise AuthorizationError(
                f"Insufficient workspace permissions. Requires '{minimum_role}' role or higher."
            )
        return auth

    return _enforce_role  # type: ignore[return-value]
