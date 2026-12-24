import pytest
from fastapi.testclient import TestClient

import securepdf.api as api
from securepdf.security import auth_manager


@pytest.fixture(autouse=True)
def clean_auth_environment(monkeypatch):
    for name in (
        "LEAKSCOPE_AUTH_ENABLED",
        "LEAKSCOPE_API_KEY",
        "LEAKSCOPE_ADMIN_PASSWORD",
        "LEAKSCOPE_ADMIN_USER",
    ):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def client():
    return TestClient(api.app)


@pytest.fixture
def fake_policy(monkeypatch):
    monkeypatch.setattr(
        api,
        "get_policy",
        lambda: {
            "warn_threshold": 30,
            "redact_threshold": 50,
            "block_threshold": 80,
            "fail_closed": True,
            "ollama_enabled": False,
            "category_actions": {},
        },
    )


PROTECTED_REQUESTS = [
    ("GET", "/api/v1/policies", {}),
    ("GET", "/api/v1/dashboard/stats", {}),
    ("GET", "/api/v1/history", {}),
    (
        "POST",
        "/api/v1/scan/text",
        {"json": {"text": "Synthetic safe test text", "use_ollama": False}},
    ),
    (
        "POST",
        "/api/v1/scan/file",
        {"files": {"file": ("sample.txt", b"safe test text", "text/plain")}},
    ),
    (
        "PUT",
        "/api/v1/policies",
        {
            "json": {
                "warn_threshold": 30,
                "redact_threshold": 50,
                "block_threshold": 80,
                "fail_closed": True,
                "ollama_enabled": False,
                "category_actions": {},
            }
        },
    ),
]


@pytest.mark.parametrize(
    "method,path,kwargs",
    PROTECTED_REQUESTS,
)
def test_protected_routes_reject_missing_credentials(
    client, monkeypatch, fake_policy, method, path, kwargs
):
    monkeypatch.setenv("LEAKSCOPE_AUTH_ENABLED", "true")

    response = client.request(method, path, **kwargs)

    assert response.status_code == 401


def test_wrong_api_key_is_rejected(client, monkeypatch, fake_policy):
    monkeypatch.setenv("LEAKSCOPE_AUTH_ENABLED", "true")
    monkeypatch.setenv("LEAKSCOPE_API_KEY", "correct-test-key")

    response = client.get(
        "/api/v1/policies",
        headers={"X-API-Key": "incorrect-test-key"},
    )

    assert response.status_code == 401


def test_correct_api_key_is_accepted(client, monkeypatch, fake_policy):
    monkeypatch.setenv("LEAKSCOPE_AUTH_ENABLED", "true")
    monkeypatch.setenv("LEAKSCOPE_API_KEY", "correct-test-key")

    response = client.get(
        "/api/v1/policies",
        headers={"X-API-Key": "correct-test-key"},
    )

    assert response.status_code == 200
    assert response.json()["warn_threshold"] == 30


def test_valid_bearer_session_is_accepted(client, monkeypatch, fake_policy):
    monkeypatch.setenv("LEAKSCOPE_AUTH_ENABLED", "true")

    token = auth_manager.create_session("audit-test-user")
    try:
        response = client.get(
            "/api/v1/policies",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert response.status_code == 200
    finally:
        auth_manager.revoke_session(token)


def test_auth_disabled_allows_local_access(client, fake_policy):
    response = client.get("/api/v1/policies")

    assert response.status_code == 200


def test_auth_status_remains_public(client, monkeypatch):
    monkeypatch.setenv("LEAKSCOPE_AUTH_ENABLED", "true")

    response = client.get("/api/v1/auth/status")

    assert response.status_code == 200
    assert response.json()["auth_enabled"] is True
    assert response.json()["authenticated"] is False


def test_logout_remains_public(client, monkeypatch):
    monkeypatch.setenv("LEAKSCOPE_AUTH_ENABLED", "true")

    response = client.post("/api/v1/auth/logout")

    assert response.status_code == 200
    assert response.json()["ok"] is True


def test_login_endpoint_remains_public(client, monkeypatch):
    monkeypatch.setenv("LEAKSCOPE_AUTH_ENABLED", "true")
    monkeypatch.setenv("LEAKSCOPE_ADMIN_PASSWORD", "test-admin-password")

    response = client.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": "wrong-password"},
    )

    assert response.status_code == 401
