
import pymupdf
from pathlib import Path

INPUT_FILE = Path("test_sensitive.pdf")
OUTPUT_FILE = Path("test_sensitive_redacted.pdf")

SENSITIVE_VALUES = [
    "alex.morgan@example.com",
    "9876543210",
    "MRN12345678",
]


def redact_pdf(input_path, output_path):
    doc = pymupdf.open(input_path)

    redaction_count = 0

    for page in doc:
        for value in SENSITIVE_VALUES:
            matches = page.search_for(value)

            for rect in matches:
                page.add_redact_annot(
                    rect,
                    fill=(0, 0, 0),
                )
                redaction_count += 1

        page.apply_redactions()

    doc.save(
        output_path,
        garbage=4,
        deflate=True,
    )
    doc.close()

    return redaction_count


def verify_pdf(path):
    doc = pymupdf.open(path)
    extracted_text = "\n".join(
        page.get_text("text") for page in doc
    )
    doc.close()

    print("\nVerification:")

    all_removed = True

    for value in SENSITIVE_VALUES:
        found = value in extracted_text
        print(f"{value}: {'FOUND' if found else 'REMOVED'}")

        if found:
            all_removed = False

    return all_removed


if __name__ == "__main__":
    count = redact_pdf(INPUT_FILE, OUTPUT_FILE)

    print(f"Redaction rectangles applied: {count}")
    print(f"Output created: {OUTPUT_FILE.resolve()}")

    if verify_pdf(OUTPUT_FILE):
        print("\nSUCCESS: All test values were removed.")
    else:
        print("\nFAIL: Sensitive text remains in the output.")
