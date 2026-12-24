import os
from fastapi.testclient import TestClient
from securepdf.api import app, auth_manager

# Save existing environment values for restoration.
keys = [
    "LEAKSCOPE_AUTH_ENABLED",
    "LEAKSCOPE_ADMIN_USER",
    "LEAKSCOPE_ADMIN_PASSWORD",
    "LEAKSCOPE_API_KEY",
]
old = {key: os.environ.get(key) for key in keys}

try:
    # Synthetic test credentials only.
    os.environ["LEAKSCOPE_AUTH_ENABLED"] = "true"
    os.environ["LEAKSCOPE_ADMIN_USER"] = "audit_admin"
    os.environ["LEAKSCOPE_ADMIN_PASSWORD"] = "Temporary-Audit-Password-927!"
    os.environ.pop("LEAKSCOPE_API_KEY", None)

    auth_manager._sessions.clear()

    with TestClient(app) as client:
        print("\n1. Authentication enabled")
        r = client.get("/health")
        print("HTTP:", r.status_code)
        print("auth_enabled:", r.json().get("auth_enabled"))

        print("\n2. Unauthenticated policy update")
        payload = {
            "warn_threshold": 90,
            "redact_threshold": 50,
            "block_threshold": 70,
            "fail_closed": True,
            "ollama_enabled": False,
            "category_actions": {},
        }
        r = client.put("/api/v1/policies", json=payload)
        print("HTTP:", r.status_code)
        print("Expected: 401")

        print("\n3. Login with incorrect password")
        r = client.post("/api/v1/auth/login", json={
            "username": "audit_admin",
            "password": "Wrong-Password"
        })
        print("HTTP:", r.status_code)
        print("Expected: 401")

        print("\n4. Login with temporary test credentials")
        r = client.post("/api/v1/auth/login", json={
            "username": "audit_admin",
            "password": "Temporary-Audit-Password-927!"
        })
        print("HTTP:", r.status_code)
        print("Login successful:", r.status_code == 200)
        print("Cookie present:", "leakscope_session" in client.cookies)

        print("\n5. Authenticated policy update authorization")
        # Invalid threshold ordering should return 422 only after
        # authentication succeeds. This avoids changing the database.
        r = client.put("/api/v1/policies", json=payload)
        print("HTTP:", r.status_code)
        print("Expected: 422 (authentication accepted; payload rejected)")

        print("\n6. Logout")
        r = client.post("/api/v1/auth/logout")
        print("HTTP:", r.status_code)

        print("\n7. Policy update after logout")
        r = client.put("/api/v1/policies", json=payload)
        print("HTTP:", r.status_code)
        print("Expected: 401")

finally:
    # Restore the environment exactly as it was.
    for key, value in old.items():
        if value is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = value

    auth_manager._sessions.clear()

print("\nAuthentication test completed.")
