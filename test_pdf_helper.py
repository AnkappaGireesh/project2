from pathlib import Path
from securepdf.api import _auto_redact_pdf

input_path = Path("test_sensitive.pdf")
output_path = Path("test_sensitive_helper_output.pdf")

if not input_path.exists():
    raise FileNotFoundError(f"Input PDF not found: {input_path}")

raw = input_path.read_bytes()

# Current function returns:
# redacted_bytes, applied_findings, skipped_findings
redacted_bytes, applied, skipped = _auto_redact_pdf(raw)

print("Applied findings:", applied)
print("Skipped findings:", skipped)

if redacted_bytes:
    output_path.write_bytes(redacted_bytes)
    print("Output:", output_path.resolve())
    print("Output size:", len(redacted_bytes), "bytes")
else:
    print("No verified redacted PDF was produced.")
    print("This is expected when redaction is incomplete.")

print("PDF helper completed.")
