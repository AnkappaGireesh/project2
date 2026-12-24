from securepdf.api import _make_text_page, _risk, _sanitize, _run_detection

def test_text_page_preserves_text():
    page = _make_text_page("hello synthetic world")
    assert page.text == "hello synthetic world"

def test_risk_empty_is_allow():
    assert _risk([]) == (0, "ALLOW")

def test_sanitize_replaces_detected_text():
    from securepdf.detection.models import Detection
    d = Detection(
        text="demo@example.com", entity_type="EMAIL_ADDRESS", page=0,
        bbox=(0, 0, 1, 1), char_start=10, char_end=26,
        confidence=0.9, source="regex", span_indices=(0,)
    )
    original = "Email: demo@example.com"
    # Correct range for the sample string is calculated from the actual value.
    start = original.index("demo@example.com")
    d = Detection(
        text="demo@example.com", entity_type="EMAIL_ADDRESS", page=0,
        bbox=(0, 0, 1, 1), char_start=start, char_end=start + len("demo@example.com"),
        confidence=0.9, source="regex", span_indices=(0,)
    )
    assert _sanitize(original, [d]) == "Email: [REDACTED_EMAIL_ADDRESS]"
