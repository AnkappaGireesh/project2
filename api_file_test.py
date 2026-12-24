from fastapi.testclient import TestClient
from securepdf.api import app
import io

with TestClient(app) as client:
    test_file = io.BytesIO(
        b"Confidential test document. "
        b"Contact test.user@example.com for details."
    )

    response = client.post(
        "/api/v1/scan/file",
        params={
            "use_ollama": "false",
            "source": "audit_test_no_ollama"
        },
        files={
            "file": (
                "audit_test.txt",
                test_file,
                "text/plain"
            )
        }
    )

    print("HTTP STATUS:", response.status_code)

    result = response.json()
    print("DECISION:", result.get("decision"))
    print("RISK SCORE:", result.get("risk_score"))
    print("FINDINGS:", result.get("findings"))
    print("SANITIZED TEXT:", result.get("sanitized_text"))
    print("RESPONSE NOTE:", result.get("note"))
