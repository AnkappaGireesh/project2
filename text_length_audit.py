import requests

url = "http://127.0.0.1:8000/api/v1/scan/text"

tests = [
    ("Normal text", "Hello LeakScopeAI"),
    ("Empty text", ""),
    ("Exactly 100000 characters", "A" * 100000),
    ("100001 characters", "A" * 100001),
]

for name, text in tests:
    try:
        response = requests.post(
            url,
            json={"text": text, "use_ollama": False},
            timeout=60,
        )
        print(f"{name}: HTTP {response.status_code}")
        if response.status_code == 422:
            print("  Validation rejection confirmed.")
        else:
            print(f"  Decision: {response.json().get('decision', 'N/A')}")
    except Exception as exc:
        print(f"{name}: ERROR - {type(exc).__name__}: {exc}")
