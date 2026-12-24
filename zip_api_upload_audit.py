from io import BytesIO
from zipfile import ZIP_DEFLATED, ZipFile

from fastapi.testclient import TestClient
from securepdf.api import app

client = TestClient(app)

def make_high_ratio_docx():
    buffer = BytesIO()
    with ZipFile(buffer, "w", compression=ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr("word/document.xml", "A" * (2 * 1024 * 1024))
    return buffer.getvalue()

def upload(label, filename, content):
    response = client.post(
        "/api/v1/scan/file",
        params={"use_ollama": "false", "source": "zip_api_audit"},
        files={"file": (filename, content,
                        "application/octet-stream")}
    )
    print(f"{label}: HTTP {response.status_code}")
    try:
        print("Response:", response.json())
    except Exception:
        print("Response body:", response.text[:500])
    print()

print("=== API upload validation audit ===")

# 1. Unsafe highly-compressed Office archive.
upload(
    "High compression-ratio DOCX",
    "unsafe.docx",
    make_high_ratio_docx()
)

# 2. Invalid Office archive content.
upload(
    "Invalid DOCX content",
    "invalid.docx",
    b"This is not a valid Office archive."
)

# 3. Upload exceeding the 15 MB limit.
upload(
    "Oversized TXT",
    "oversized.txt",
    b"A" * (15 * 1024 * 1024 + 1)
)
