"""Argon2id password hashing, password policy checks, and JWT token helpers."""

import hashlib
import hmac
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

import jwt
from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from jwt import PyJWTError

from app.core.config import Settings
from app.core.exceptions import AuthenticationError, BadRequestError

_JWT_ISSUER = "shadowtrace"
_JWT_AUDIENCE = "shadowtrace-api"

_password_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)


def hash_password(password: str) -> str:
    """Hash a plaintext password with Argon2id."""
    return _password_hasher.hash(password)


def verify_password(password: str, password_hash: str) -> tuple[bool, bool]:
    """Verify a password against an Argon2id hash and report if rehash is needed."""
    try:
        valid = _password_hasher.verify(password_hash, password)
    except (VerifyMismatchError, InvalidHashError, VerificationError):
        return False, False
    return valid, _password_hasher.check_needs_rehash(password_hash)


def validate_password_strength(password: str) -> str:
    """Enforce baseline password complexity without echoing sensitive material."""
    if not password or not password.strip():
        raise BadRequestError("Password cannot be empty or whitespace only.")
    if len(password) < 10 or len(password) > 128:
        raise BadRequestError("Password must be between 10 and 128 characters long.")
    has_upper = any(ch.isupper() for ch in password)
    has_lower = any(ch.islower() for ch in password)
    has_digit_or_symbol = any(ch.isdigit() or not ch.isalnum() for ch in password)
    if not (has_upper and has_lower and has_digit_or_symbol):
        raise BadRequestError(
            "Password must include uppercase, lowercase, and at least one number or symbol."
        )
    return password


def hash_refresh_token(raw_token: str, settings: Settings) -> str:
    """Compute a keyed HMAC-SHA256 digest for storing refresh tokens safely."""
    secret = settings.JWT_SECRET_KEY.get_secret_value().encode("utf-8")
    return hmac.new(secret, raw_token.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_refresh_token_hash(raw_token: str, expected_hash: str, settings: Settings) -> bool:
    """Constant-time verification of a refresh token against its stored digest."""
    computed = hash_refresh_token(raw_token, settings)
    return hmac.compare_digest(computed, expected_hash)


def create_access_token(
    *,
    user_id: uuid.UUID,
    session_id: uuid.UUID,
    workspace_id: uuid.UUID,
    settings: Settings,
) -> tuple[str, int]:
    """Create a short-lived signed JWT access token bound to a user session."""
    now = datetime.now(UTC)
    ttl_seconds = settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60
    expires_at = now + timedelta(seconds=ttl_seconds)
    payload = {
        "sub": str(user_id),
        "sid": str(session_id),
        "wid": str(workspace_id),
        "jti": uuid.uuid4().hex,
        "type": "access",
        "iss": _JWT_ISSUER,
        "aud": _JWT_AUDIENCE,
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    token = jwt.encode(
        payload,
        settings.JWT_SECRET_KEY.get_secret_value(),
        algorithm=settings.JWT_ALGORITHM,
    )
    return token, ttl_seconds


def create_refresh_token(
    *,
    user_id: uuid.UUID,
    session_id: uuid.UUID,
    workspace_id: uuid.UUID,
    jti: str,
    settings: Settings,
) -> tuple[str, datetime]:
    """Create a rotatable signed JWT refresh token associated with a session jti."""
    now = datetime.now(UTC)
    expires_at = now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
    payload = {
        "sub": str(user_id),
        "sid": str(session_id),
        "wid": str(workspace_id),
        "jti": jti,
        "type": "refresh",
        "iss": _JWT_ISSUER,
        "aud": _JWT_AUDIENCE,
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    token = jwt.encode(
        payload,
        settings.JWT_SECRET_KEY.get_secret_value(),
        algorithm=settings.JWT_ALGORITHM,
    )
    return token, expires_at


def decode_token(
    token: str,
    *,
    expected_type: Literal["access", "refresh"],
    settings: Settings,
) -> dict[str, Any]:
    """Decode and validate a ShadowTrace JWT access or refresh token."""
    try:
        payload = jwt.decode(
            token,
            settings.JWT_SECRET_KEY.get_secret_value(),
            algorithms=[settings.JWT_ALGORITHM],
            issuer=_JWT_ISSUER,
            audience=_JWT_AUDIENCE,
            options={"require": ["sub", "sid", "wid", "jti", "type", "iat", "exp"]},
        )
    except PyJWTError as exc:
        raise AuthenticationError("Invalid or expired authentication token.") from exc

    if payload.get("type") != expected_type:
        raise AuthenticationError("Invalid authentication token type.")

    return payload
