from datetime import datetime, timedelta, timezone
from typing import Any, Literal

import jwt

from app.core.config import settings
from app.schemas.user import User

TokenType = Literal["access", "refresh"]


def _encode_token(
    user: User,
    token_type: TokenType,
    expires_delta: timedelta,
) -> str:
    if settings.SECRET_KEY is None:
        raise RuntimeError("SECRET_KEY is not set")

    now = datetime.now(timezone.utc)
    payload: dict[str, Any] = {
        "sub": str(user.id),
        "type": token_type,
        "role": user.role.value,
        "iat": now,
        "exp": now + expires_delta,
    }
    return jwt.encode(payload, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def _decode_token(token: str, expected_type: TokenType) -> str | None:
    if settings.SECRET_KEY is None:
        raise RuntimeError("SECRET_KEY is not set")

    try:
        payload = jwt.decode(
            token,
            settings.SECRET_KEY,
            algorithms=[settings.ALGORITHM],
        )
    except jwt.InvalidTokenError:
        return None

    if payload.get("type") != expected_type:
        return None

    subject = payload.get("sub")
    return subject if isinstance(subject, str) else None


def create_access_token(
    user: User,
    expires_delta: timedelta | None = None,
) -> str:
    delta = (
        expires_delta
        if expires_delta is not None
        else timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    )
    return _encode_token(user, "access", delta)


def create_refresh_token(
    user: User,
    expires_delta: timedelta | None = None,
) -> str:
    delta = (
        expires_delta
        if expires_delta is not None
        else timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
    )
    return _encode_token(user, "refresh", delta)


def decode_access_token(token: str) -> str | None:
    return _decode_token(token, "access")


def decode_refresh_token(token: str) -> str | None:
    return _decode_token(token, "refresh")
