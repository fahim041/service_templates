from fastapi import APIRouter, HTTPException, status

from app.core.config import settings
from app.core.security import (
    create_access_token,
    create_refresh_token,
    decode_refresh_token,
)
from app.schemas.token import LoginRequest, RefreshTokenRequest, Token
from app.schemas.user import User
from app.services.user_service import UserNotFoundError, UserServiceDep

router = APIRouter(prefix="/auth", tags=["auth"])


def _build_token(user: User) -> Token:
    return Token(
        access_token=create_access_token(user),
        refresh_token=create_refresh_token(user),
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    )


@router.post("/token", response_model=Token)
async def login(
    data: LoginRequest,
    user_service: UserServiceDep,
) -> Token:
    user = await user_service.authenticate_user(data.email, data.password)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return _build_token(user)


@router.post("/refresh", response_model=Token)
async def refresh(
    data: RefreshTokenRequest,
    user_service: UserServiceDep,
) -> Token:
    credentials_error = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid refresh token",
        headers={"WWW-Authenticate": "Bearer"},
    )

    subject = decode_refresh_token(data.refresh_token)
    if subject is None:
        raise credentials_error

    try:
        user_id = int(subject)
    except ValueError:
        raise credentials_error from None

    try:
        user = await user_service.get_user_by_id(user_id)
    except UserNotFoundError:
        raise credentials_error from None

    return _build_token(user)
