from fastapi.testclient import TestClient
from securepdf.api import app
import io

with TestClient(app) as client:

    def show(title, response):
        print("\n==========", title, "==========")
        print("Status:", response.status_code)
        print("Response:", response.text[:3000])

    show("HEALTH", client.get("/health"))

    show("AUTH STATUS",
         client.get("/api/v1/auth/status"))

    show("GET POLICIES",
         client.get("/api/v1/policies"))

    payload = {
        "text": "Contact test.user@example.com for the test.",
        "use_ollama": False,
        "source": "audit_test"
    }

    show("TEXT SCAN",
         client.post("/api/v1/scan/text", json=payload))

    show("DASHBOARD",
         client.get("/api/v1/dashboard/stats"))

    show("SCAN HISTORY",
         client.get("/api/v1/history"))

    test_file = io.BytesIO(
        b"Confidential test document. "
        b"Contact test.user@example.com for details."
    )

    files = {
        "file": ("audit_test.txt", test_file, "text/plain")
    }

    data = {
        "use_ollama": "false",
        "source": "audit_test"
    }

    show("FILE SCAN",
         client.post(
             "/api/v1/scan/file",
             files=files,
             data=data
         ))

print("\nAPI TESTS COMPLETED")
