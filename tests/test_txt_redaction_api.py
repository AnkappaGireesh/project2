import base64

import pytest
from fastapi.testclient import TestClient

import securepdf.api as api
from securepdf.detection.models import Detection


ORIGINAL = "Contact demo@example.com"


@pytest.fixture(autouse=True)
def local_test_environment(monkeypatch):
    monkeypatch.delenv("LEAKSCOPE_AUTH_ENABLED", raising=False)
    monkeypatch.delenv("LEAKSCOPE_API_KEY", raising=False)
    monkeypatch.delenv("LEAKSCOPE_ADMIN_PASSWORD", raising=False)


@pytest.fixture
def client():
    return TestClient(api.app)


@pytest.fixture
def isolated_api(monkeypatch):
    monkeypatch.setattr(api, "get_policy", lambda: {
        "warn_threshold": 15,
        "redact_threshold": 40,
        "block_threshold": 70,
        "fail_closed": True,
        "ollama_enabled": False,
        "category_actions": {},
    })
    monkeypatch.setattr(
        api, "_risk",
        lambda findings, policy=None: (55, "REDACT") if findings else (0, "ALLOW"),
    )
    monkeypatch.setattr(api, "save_scan_event", lambda **kwargs: None)


def make_finding(text=ORIGINAL):
    value = "demo@example.com"
    start = text.index(value)
    return Detection(
        text=value,
        entity_type="EMAIL_ADDRESS",
        page=0,
        bbox=(0, 0, 1, 1),
        char_start=start,
        char_end=start + len(value),
        confidence=0.9,
        source="regex",
        span_indices=(0,),
    )


def upload_txt(client):
    return client.post(
        "/api/v1/scan/file",
        params={"use_ollama": "false", "source": "pytest"},
        files={
            "file": (
                "sample.txt",
                ORIGINAL.encode("utf-8"),
                "text/plain",
            )
        },
    )


def test_file_endpoint_returns_verified_txt_replacement(
    client, isolated_api, monkeypatch
):
    finding = make_finding()
    calls = []

    def fake_detection(text, use_ollama):
        calls.append(text)
        if text == ORIGINAL:
            return [finding]
        return []

    monkeypatch.setattr(api, "_run_detection", fake_detection)

    response = upload_txt(client)

    assert response.status_code == 200
    data = response.json()

    assert data["decision"] == "REDACT"
    assert data["txt_redaction_status"] == "verified"
    assert data["redacted_txt_filename"] == "sample_redacted.txt"
    assert data["redacted_txt_base64"] is not None

    sanitized = base64.b64decode(
        data["redacted_txt_base64"]
    ).decode("utf-8")

    assert "demo@example.com" not in sanitized
    assert "[REDACTED_EMAIL_ADDRESS]" in sanitized
    assert len(calls) == 2


def test_file_endpoint_blocks_txt_replacement_if_findings_remain(
    client, isolated_api, monkeypatch
):
    finding = make_finding()

    def fake_detection(text, use_ollama):
        if text == ORIGINAL:
            return [finding]
        return [finding]

    monkeypatch.setattr(api, "_run_detection", fake_detection)

    response = upload_txt(client)

    assert response.status_code == 200
    data = response.json()

    assert data["txt_redaction_status"] == "verification_failed"
    assert data["redacted_txt_base64"] is None
    assert data["redacted_txt_filename"] is None


def test_file_endpoint_leaves_clean_txt_without_replacement(
    client, isolated_api, monkeypatch
):
    monkeypatch.setattr(
        api, "_run_detection",
        lambda text, use_ollama: [],
    )

    response = client.post(
        "/api/v1/scan/file",
        params={"use_ollama": "false", "source": "pytest"},
        files={
            "file": (
                "clean.txt",
                b"This is synthetic harmless text.",
                "text/plain",
            )
        },
    )

    assert response.status_code == 200
    data = response.json()

    assert data["decision"] == "ALLOW"
    assert data["txt_redaction_status"] == "not_applicable"
    assert data["redacted_txt_base64"] is None
    assert data["redacted_txt_filename"] is None
