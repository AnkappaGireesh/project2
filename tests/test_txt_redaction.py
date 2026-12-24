import base64
from dataclasses import replace

import securepdf.api as api
from securepdf.detection.models import Detection


ORIGINAL = "Contact demo@example.com"


def make_email_detection(text=ORIGINAL):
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


def test_txt_redaction_verified_when_second_pass_is_clean(monkeypatch):
    finding = make_email_detection()

    def fake_detection(text, use_ollama):
        assert "[REDACTED_EMAIL_ADDRESS]" in text
        assert use_ollama is False
        return []

    monkeypatch.setattr(api, "_run_detection", fake_detection)

    status, encoded = api._verified_txt_redaction(
        ORIGINAL, [finding]
    )

    assert status == "verified"
    assert encoded is not None

    sanitized = base64.b64decode(encoded).decode("utf-8")
    assert "demo@example.com" not in sanitized
    assert "[REDACTED_EMAIL_ADDRESS]" in sanitized


def test_txt_redaction_fails_when_second_pass_finds_remaining_data(monkeypatch):
    finding = make_email_detection()

    monkeypatch.setattr(
        api,
        "_run_detection",
        lambda text, use_ollama: [finding],
    )

    status, encoded = api._verified_txt_redaction(
        ORIGINAL, [finding]
    )

    assert status == "verification_failed"
    assert encoded is None


def test_txt_redaction_fails_when_second_pass_raises(monkeypatch):
    finding = make_email_detection()

    def failing_detection(text, use_ollama):
        raise RuntimeError("Synthetic detector failure")

    monkeypatch.setattr(api, "_run_detection", failing_detection)

    status, encoded = api._verified_txt_redaction(
        ORIGINAL, [finding]
    )

    assert status == "verification_failed"
    assert encoded is None


def test_txt_redaction_fails_when_sanitization_changes_nothing(monkeypatch):
    finding = make_email_detection()
    finding = replace(finding, char_start=500, char_end=516)

    def unexpected_detection(text, use_ollama):
        raise AssertionError("Second pass must not run")

    monkeypatch.setattr(api, "_run_detection", unexpected_detection)

    status, encoded = api._verified_txt_redaction(
        ORIGINAL, [finding]
    )

    assert status == "verification_failed"
    assert encoded is None


def test_txt_redaction_ignores_email_field_label_only_in_verification(monkeypatch):
    original = "Email: demo@example.com"
    finding = make_email_detection(original)
    seen = {}

    def fake_detection(text, use_ollama):
        seen["text"] = text
        assert use_ollama is False
        assert "field: [REDACTED_EMAIL_ADDRESS]" in text
        return []

    monkeypatch.setattr(api, "_run_detection", fake_detection)

    status, encoded = api._verified_txt_redaction(original, [finding])

    assert status == "verified"
    assert encoded is not None

    delivered = base64.b64decode(encoded).decode("utf-8")
    assert delivered == "Email: [REDACTED_EMAIL_ADDRESS]"
    assert "field:" not in delivered


def test_txt_redaction_still_fails_for_genuine_remaining_person(monkeypatch):
    original = (
        "Email: demo@example.com\\n"
        "Contact person: Michael Johnson"
    )
    finding = make_email_detection(original)

    person_start = original.index("Michael Johnson")
    person = Detection(
        text="Michael Johnson",
        entity_type="PERSON",
        page=0,
        bbox=(0, 0, 1, 1),
        char_start=person_start,
        char_end=person_start + len("Michael Johnson"),
        confidence=0.9,
        source="test",
        span_indices=(0,),
    )

    def fake_detection(text, use_ollama):
        assert "field: [REDACTED_EMAIL_ADDRESS]" in text
        assert "Michael Johnson" in text
        return [person]

    monkeypatch.setattr(api, "_run_detection", fake_detection)

    status, encoded = api._verified_txt_redaction(original, [finding])

    assert status == "verification_failed"
    assert encoded is None


def test_txt_redaction_preserves_numbered_email_label(monkeypatch):
    original = "Email 2: sarah.williams@example.org"

    label = Detection(
        text="Email 2",
        entity_type="PERSON",
        page=0,
        bbox=(0, 0, 1, 1),
        char_start=0,
        char_end=len("Email 2"),
        confidence=0.85,
        source="test",
        span_indices=(0,),
    )

    email_value = "sarah.williams@example.org"
    email = Detection(
        text=email_value,
        entity_type="EMAIL_ADDRESS",
        page=0,
        bbox=(0, 0, 1, 1),
        char_start=original.index(email_value),
        char_end=len(original),
        confidence=1.0,
        source="test",
        span_indices=(0,),
    )

    def fake_detection(text, use_ollama):
        assert "field: [REDACTED_EMAIL_ADDRESS]" in text
        assert "sarah.williams@example.org" not in text
        assert use_ollama is False
        return []

    monkeypatch.setattr(api, "_run_detection", fake_detection)

    status, encoded = api._verified_txt_redaction(
        original, [label, email]
    )

    assert status == "verified"
    assert encoded is not None

    delivered = base64.b64decode(encoded).decode("utf-8")
    assert delivered == "Email 2: [REDACTED_EMAIL_ADDRESS]"
    assert email_value not in delivered
