import os
from fastapi.testclient import TestClient
from securepdf.api import app, auth_manager

keys = [
    "LEAKSCOPE_AUTH_ENABLED",
    "LEAKSCOPE_ADMIN_USER",
    "LEAKSCOPE_ADMIN_PASSWORD",
    "LEAKSCOPE_API_KEY",
]
old = {k: os.environ.get(k) for k in keys}

try:
    os.environ["LEAKSCOPE_AUTH_ENABLED"] = "true"
    os.environ["LEAKSCOPE_ADMIN_USER"] = "audit_admin"
    os.environ["LEAKSCOPE_ADMIN_PASSWORD"] = "Temporary-Audit-Password-927!"
    os.environ.pop("LEAKSCOPE_API_KEY", None)

    auth_manager._sessions.clear()

    with TestClient(app) as client:
        endpoints = [
            ("GET", "/api/v1/policies"),
            ("GET", "/api/v1/dashboard/stats"),
            ("GET", "/api/v1/history"),
        ]

        print("\nUNAUTHENTICATED ACCESS TEST")
        for method, path in endpoints:
            r = client.get(path)
            print(f"{method} {path}: HTTP {r.status_code}")

        print("\nAUTHENTICATED LOGIN")
        r = client.post("/api/v1/auth/login", json={
            "username": "audit_admin",
            "password": "Temporary-Audit-Password-927!"
        })
        print("Login HTTP:", r.status_code)

        print("\nAUTHENTICATED ACCESS TEST")
        for method, path in endpoints:
            r = client.get(path)
            print(f"{method} {path}: HTTP {r.status_code}")

finally:
    for k, v in old.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v

    auth_manager._sessions.clear()

print("\nEndpoint access audit completed.")
