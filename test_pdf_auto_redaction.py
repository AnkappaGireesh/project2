
import pymupdf
from pathlib import Path
from securepdf.api import _run_detection

INPUT_FILE = Path("test_sensitive.pdf")
OUTPUT_FILE = Path("test_sensitive_auto_redacted.pdf")

SAFE_ENTITY_TYPES = {
    "EMAIL_ADDRESS",
    "INDIAN_PHONE",
    "MEDICAL_RECORD_NUMBER",
}


def redact_pdf():
    doc = pymupdf.open(INPUT_FILE)

    redacted_count = 0
    skipped = []

    for page_number, page in enumerate(doc, start=1):
        page_text = page.get_text("text")

        findings = _run_detection(
            page_text,
            use_ollama=False,
        )

        for finding in findings:
            entity = finding.entity_type.upper()

            if entity not in SAFE_ENTITY_TYPES:
                skipped.append({
                    "entity": entity,
                    "text": finding.text,
                    "reason": "Not enabled for automatic PDF redaction",
                })
                continue

            rectangles = page.search_for(finding.text)

            if not rectangles:
                raise RuntimeError(
                    f"Could not locate {entity} on page {page_number}"
                )

            for rect in rectangles:
                page.add_redact_annot(
                    rect,
                    fill=(0, 0, 0),
                )
                redacted_count += 1

        page.apply_redactions()

    doc.save(
        OUTPUT_FILE,
        garbage=4,
        deflate=True,
    )
    doc.close()

    return redacted_count, skipped


def verify():
    doc = pymupdf.open(OUTPUT_FILE)

    text = "\n".join(
        page.get_text("text") for page in doc
    )

    doc.close()

    values = [
        "alex.morgan@example.com",
        "9876543210",
        "MRN12345678",
    ]

    success = True

    for value in values:
        removed = value not in text
        print(f"{value}: {'REMOVED' if removed else 'FOUND'}")

        if not removed:
            success = False

    return success


if __name__ == "__main__":
    count, skipped = redact_pdf()

    print("Redactions applied:", count)
    print("Skipped findings:", skipped)
    print("Output:", OUTPUT_FILE.resolve())

    print("\nVerification:")
    if verify():
        print("SUCCESS: Targeted sensitive values removed.")
    else:
        print("FAIL: Sensitive values remain.")
