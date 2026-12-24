"""Custom address and location recognizers complementing spaCy NER."""

from __future__ import annotations

from presidio_analyzer import Pattern, PatternRecognizer

# Street address pattern: house/unit number + street name + street suffix
# (e.g. "221B Baker Street", "42 MG Road", "123 Maple Ave, Austin, TX 78701").
_STREET_ADDRESS_PATTERN = Pattern(
    name="street_address_pattern",
    regex=(
        r"\b\d{1,5}[A-Za-z]?(?:/\d{1,4})?\s+"
        r"(?:[A-Za-z0-9'.-]+\s+){1,4}"
        r"(?:Street|St|Avenue|Ave|Road|Rd|Lane|Ln|Boulevard|Blvd|Drive|Dr|"
        r"Court|Ct|Way|Parkway|Pkwy|Terrace|Nagar|Marg|Cross|Main)\b"
        r"(?:,?\s*(?:[A-Za-z.\s]{2,30})(?:,?\s*(?:[A-Z]{2}\s+)?\d{5,6})?)?"
    ),
    score=0.90,
)

# Indian/US postal PIN/ZIP with explicit label context.
_POSTAL_CODE_CONTEXT_PATTERN = Pattern(
    name="postal_code_context_pattern",
    regex=r"(?i)\b(?:PIN|PIN\s*Code|Postal\s*Code|ZIP(?:\s*Code)?)\s*[:#-]?\s*\d{5,6}\b",
    score=0.75,
)

STREET_ADDRESS_RECOGNIZER = PatternRecognizer(
    supported_entity="LOCATION",
    patterns=[_STREET_ADDRESS_PATTERN, _POSTAL_CODE_CONTEXT_PATTERN],
    context=["address", "residence", "located", "street", "city", "pin", "zip"],
)

ADDRESS_RECOGNIZERS = [STREET_ADDRESS_RECOGNIZER]
