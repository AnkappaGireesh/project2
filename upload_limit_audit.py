from fastapi.testclient import TestClient
from securepdf.api import app

LIMIT = 15 * 1024 * 1024

# Synthetic oversized TXT file: 15 MB + 1 byte.
content = b"A" * (LIMIT + 1)

with TestClient(app) as client:
    response = client.post(
        "/api/v1/scan/file",
        params={
            "use_ollama": "false",
            "source": "upload_limit_audit"
        },
        files={
            "file": (
                "oversized_audit.txt",
                content,
                "text/plain"
            )
        }
    )

    print("HTTP status:", response.status_code)
    print("Expected status: 413")
    print("PASS:", response.status_code == 413)
    print("Response:", response.json())
