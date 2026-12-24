from io import BytesIO
import zipfile

from securepdf.security import validate_file_content

# Create a synthetic Office-like ZIP archive.
buffer = BytesIO()

with zipfile.ZipFile(
    buffer,
    "w",
    compression=zipfile.ZIP_DEFLATED
) as archive:
    archive.writestr(
        "[Content_Types].xml",
        '<?xml version="1.0"?><Types></Types>'
    )
    archive.writestr(
        "word/document.xml",
        b"A" * (32 * 1024 * 1024)
    )

raw = buffer.getvalue()

print("Compressed archive size:", len(raw), "bytes")
print("Expanded test content: 32 MB")
print("Upload limit: 15 MB")

try:
    result = validate_file_content(
        "audit_test.docx",
        raw,
        max_bytes=15 * 1024 * 1024
    )
    print("Validation result:", result)
    print("ZIP size-limit protection: NOT ENFORCED")
except Exception as exc:
    print("Archive rejected:", type(exc).__name__, str(exc))
