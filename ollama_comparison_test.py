from fastapi.testclient import TestClient
from securepdf.api import app

client = TestClient(app)

test_text = (
    "Please contact test.user@example.com. "
    "The reference code is ABC123."
)

for enabled in (False, True):
    response = client.post(
        "/api/v1/scan/text",
        json={
            "text": test_text,
            "use_ollama": enabled,
            "source": "ollama_comparison"
        }
    )

    print("\nOllama enabled:", enabled)
    print("HTTP status:", response.status_code)

    if response.status_code == 200:
        result = response.json()
        print("Decision:", result.get("decision"))
        print("Risk score:", result.get("risk_score"))
        print("Findings:", [
            item.get("entity_type")
            for item in result.get("findings", [])
        ])
        print("Sanitized:", result.get("sanitized_text"))
    else:
        print("Response:", response.text)
