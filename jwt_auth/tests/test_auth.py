import asyncio
import uuid
from datetime import timedelta

import asyncpg
import jwt
import pytest
from fastapi.testclient import TestClient

from app.core.config import settings
from app.core.security import create_access_token, create_refresh_token
from app.main import app
from app.schemas.user import Role, User

USER_PASSWORD = "password123"


def _user(user_id: int, role: Role = Role.USER) -> User:
    return User(
        id=user_id,
        name="Test User",
        email="token-test@example.com",
        password="not-used",
        role=role,
    )


def _decode(token: str) -> dict:
    return jwt.decode(
        token,
        settings.SECRET_KEY,
        algorithms=[settings.ALGORITHM],
    )


def _set_role(user_id: int, role: str) -> None:
    async def run() -> None:
        conn = await asyncpg.connect(str(settings.DATABASE_URL))
        try:
            await conn.execute(
                "UPDATE users SET role = $1 WHERE id = $2",
                role,
                user_id,
            )
        finally:
            await conn.close()

    asyncio.run(run())


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def user(client):
    payload = {
        "name": "Jane Doe",
        "email": f"auth-{uuid.uuid4().hex}@example.com",
        "password": USER_PASSWORD,
    }
    response = client.post("/users/", json=payload)
    body = response.json()
    yield payload, body
    client.delete(f"/users/{body['id']}")


def _login(client, email: str, password: str):
    return client.post(
        "/auth/token",
        json={"email": email, "password": password},
    )


def test_login_returns_token(client, user):
    payload, _ = user

    response = _login(client, payload["email"], USER_PASSWORD)

    assert response.status_code == 200
    body = response.json()
    assert body["token_type"] == "bearer"
    assert body["access_token"]
    assert body["refresh_token"]
    assert body["expires_in"] == 15 * 60


def test_login_tokens_contain_role(client, user):
    payload, body = user

    tokens = _login(client, payload["email"], USER_PASSWORD).json()

    for token in (tokens["access_token"], tokens["refresh_token"]):
        claims = _decode(token)
        assert claims["sub"] == str(body["id"])
        assert claims["role"] == "user"


def test_create_access_token_with_role_claim():
    token = create_access_token(_user(42, Role.ADMIN))

    claims = _decode(token)

    assert claims["sub"] == "42"
    assert claims["role"] == "admin"


def test_refresh_uses_current_role_from_db(client, user):
    payload, body = user
    tokens = _login(client, payload["email"], USER_PASSWORD).json()

    _set_role(body["id"], "admin")
    response = client.post(
        "/auth/refresh",
        json={"refresh_token": tokens["refresh_token"]},
    )

    assert response.status_code == 200
    new_tokens = response.json()
    assert _decode(new_tokens["access_token"])["role"] == "admin"
    assert _decode(new_tokens["refresh_token"])["role"] == "admin"


def test_login_with_wrong_password(client, user):
    payload, _ = user

    response = _login(client, payload["email"], "wrong-password")

    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


def test_login_with_unknown_email(client):
    response = _login(client, "nobody@example.com", USER_PASSWORD)

    assert response.status_code == 401


def test_login_requires_json_body(client, user):
    payload, _ = user

    response = client.post(
        "/auth/token",
        data={"username": payload["email"], "password": USER_PASSWORD},
    )

    assert response.status_code == 422


def test_me_returns_current_user(client, user):
    payload, body = user
    token = _login(client, payload["email"], USER_PASSWORD).json()["access_token"]

    response = client.get("/users/me", headers={"Authorization": f"Bearer {token}"})

    assert response.status_code == 200
    assert response.json() == {
        "id": body["id"],
        "name": payload["name"],
        "email": payload["email"],
        "role": "user",
    }


def test_me_without_token(client):
    response = client.get("/users/me")

    assert response.status_code == 401


def test_me_with_invalid_token(client):
    response = client.get(
        "/users/me",
        headers={"Authorization": "Bearer not-a-real-token"},
    )

    assert response.status_code == 401


def test_me_with_expired_token(client, user):
    _, body = user
    expired_token = create_access_token(
        _user(body["id"]), expires_delta=timedelta(seconds=-1)
    )

    response = client.get(
        "/users/me",
        headers={"Authorization": f"Bearer {expired_token}"},
    )

    assert response.status_code == 401


def test_me_with_token_for_deleted_user(client, user):
    payload, body = user
    token = _login(client, payload["email"], USER_PASSWORD).json()["access_token"]
    client.delete(f"/users/{body['id']}")

    response = client.get("/users/me", headers={"Authorization": f"Bearer {token}"})

    assert response.status_code == 401


def test_refresh_returns_new_tokens(client, user):
    payload, body = user
    tokens = _login(client, payload["email"], USER_PASSWORD).json()

    response = client.post(
        "/auth/refresh",
        json={"refresh_token": tokens["refresh_token"]},
    )

    assert response.status_code == 200
    new_tokens = response.json()
    assert new_tokens["access_token"]
    assert new_tokens["refresh_token"]
    assert new_tokens["expires_in"] == 15 * 60

    me_response = client.get(
        "/users/me",
        headers={"Authorization": f"Bearer {new_tokens['access_token']}"},
    )
    assert me_response.status_code == 200
    assert me_response.json()["id"] == body["id"]


def test_refresh_with_invalid_token(client):
    response = client.post("/auth/refresh", json={"refresh_token": "not-a-real-token"})

    assert response.status_code == 401


def test_refresh_rejects_access_token(client, user):
    payload, _ = user
    tokens = _login(client, payload["email"], USER_PASSWORD).json()

    response = client.post(
        "/auth/refresh",
        json={"refresh_token": tokens["access_token"]},
    )

    assert response.status_code == 401


def test_refresh_with_expired_token(client, user):
    _, body = user
    expired_token = create_refresh_token(
        _user(body["id"]), expires_delta=timedelta(seconds=-1)
    )

    response = client.post(
        "/auth/refresh",
        json={"refresh_token": expired_token},
    )

    assert response.status_code == 401


def test_me_rejects_refresh_token(client, user):
    payload, _ = user
    tokens = _login(client, payload["email"], USER_PASSWORD).json()

    response = client.get(
        "/users/me",
        headers={"Authorization": f"Bearer {tokens['refresh_token']}"},
    )

    assert response.status_code == 401


def test_refresh_for_deleted_user(client, user):
    payload, body = user
    tokens = _login(client, payload["email"], USER_PASSWORD).json()
    client.delete(f"/users/{body['id']}")

    response = client.post(
        "/auth/refresh",
        json={"refresh_token": tokens["refresh_token"]},
    )

    assert response.status_code == 401
