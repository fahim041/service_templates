import uuid

import pytest
from fastapi.testclient import TestClient

from app.main import app

USER_PASSWORD = "password123"


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as test_client:
        yield test_client


def _payload() -> dict:
    return {
        "name": "John Doe",
        "email": f"test-{uuid.uuid4().hex}@example.com",
        "password": USER_PASSWORD,
    }


@pytest.fixture
def created_user(client):
    payload = _payload()
    response = client.post("/users/", json=payload)
    body = response.json()
    yield payload, response, body
    client.delete(f"/users/{body['id']}")


def test_create_user(created_user):
    _, response, body = created_user

    assert response.status_code == 201
    assert body["name"] == "John Doe"
    assert body["role"] == "user"
    assert "password" not in body


def test_get_user(client, created_user):
    payload, _, body = created_user

    response = client.get(f"/users/{body['id']}")

    assert response.status_code == 200
    assert response.json()["email"] == payload["email"]
    assert response.json()["role"] == "user"


def test_get_missing_user_returns_404(client):
    response = client.get("/users/999999999")

    assert response.status_code == 404


def test_duplicate_email(client, created_user):
    payload, _, _ = created_user

    response = client.post("/users/", json=payload)

    assert response.status_code == 400


def test_delete_user(client, created_user):
    _, _, body = created_user

    delete_response = client.delete(f"/users/{body['id']}")

    assert delete_response.status_code == 204
    assert client.get(f"/users/{body['id']}").status_code == 404
