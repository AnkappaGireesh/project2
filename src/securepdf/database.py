"""SQLite persistence for privacy-preserving scan audit logs and configurable DLP policies."""

from __future__ import annotations

from contextlib import closing

import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DB_PATH = PROJECT_ROOT / "leakscopeai.db"

DEFAULT_POLICY: dict[str, Any] = {
    "warn_threshold": 15,
    "redact_threshold": 40,
    "block_threshold": 70,
    "fail_closed": True,
    "ollama_enabled": True,
    "category_actions": {
        "API_KEY": "DEFAULT",
        "AWS_ACCESS_KEY": "DEFAULT",
        "PASSWORD": "DEFAULT",
        "CREDIT_CARD": "DEFAULT",
        "PAN_LIKE": "DEFAULT",
        "AADHAAR_LIKE": "DEFAULT",
        "EMAIL_ADDRESS": "DEFAULT",
        "INDIAN_PHONE": "DEFAULT",
        "PHONE_NUMBER": "DEFAULT",
        "MEDICAL_RECORD_NUMBER": "DEFAULT",
        "MRN": "DEFAULT",
        "PERSON": "DEFAULT",
        "LOCATION": "DEFAULT",
    },
}


def _resolved_db_path() -> Path:
    env_override = os.environ.get("LEAKSCOPE_DB_PATH", "").strip()
    if env_override:
        return Path(env_override)
    return DB_PATH


def get_connection() -> sqlite3.Connection:
    db_file = _resolved_db_path()
    db_file.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_file)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    """Create scan_events and policy_settings tables if absent."""
    with closing(get_connection()) as conn, conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scan_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                source TEXT NOT NULL,
                scan_type TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                decision TEXT NOT NULL,
                finding_count INTEGER NOT NULL,
                finding_types TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS policy_settings (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                updated_at TEXT NOT NULL,
                policy_json TEXT NOT NULL
            )
            """
        )
        existing = conn.execute("SELECT id FROM policy_settings WHERE id = 1").fetchone()
        if existing is None:
            conn.execute(
                "INSERT INTO policy_settings (id, updated_at, policy_json) VALUES (1, ?, ?)",
                (datetime.now(timezone.utc).isoformat(), json.dumps(DEFAULT_POLICY)),
            )


def get_policy() -> dict[str, Any]:
    """Return active DLP policy merged with defaults."""
    init_db()
    with closing(get_connection()) as conn, conn:
        row = conn.execute("SELECT policy_json, updated_at FROM policy_settings WHERE id = 1").fetchone()
    if row is None:
        return {**DEFAULT_POLICY, "updated_at": datetime.now(timezone.utc).isoformat()}
    stored = json.loads(row["policy_json"])
    merged = {
        "warn_threshold": int(stored.get("warn_threshold", DEFAULT_POLICY["warn_threshold"])),
        "redact_threshold": int(stored.get("redact_threshold", DEFAULT_POLICY["redact_threshold"])),
        "block_threshold": int(stored.get("block_threshold", DEFAULT_POLICY["block_threshold"])),
        "fail_closed": bool(stored.get("fail_closed", DEFAULT_POLICY["fail_closed"])),
        "ollama_enabled": bool(stored.get("ollama_enabled", DEFAULT_POLICY["ollama_enabled"])),
        "category_actions": {
            **DEFAULT_POLICY["category_actions"],
            **(stored.get("category_actions") or {}),
        },
        "updated_at": row["updated_at"],
    }
    return merged


def save_policy(policy: dict[str, Any]) -> dict[str, Any]:
    """Persist validated policy thresholds and per-entity overrides."""
    init_db()
    now = datetime.now(timezone.utc).isoformat()
    clean_payload = {
        "warn_threshold": int(policy["warn_threshold"]),
        "redact_threshold": int(policy["redact_threshold"]),
        "block_threshold": int(policy["block_threshold"]),
        "fail_closed": bool(policy["fail_closed"]),
        "ollama_enabled": bool(policy["ollama_enabled"]),
        "category_actions": dict(policy.get("category_actions") or {}),
    }
    with closing(get_connection()) as conn, conn:
        conn.execute(
            """
            INSERT INTO policy_settings (id, updated_at, policy_json)
            VALUES (1, ?, ?)
            ON CONFLICT(id) DO UPDATE SET updated_at = excluded.updated_at, policy_json = excluded.policy_json
            """,
            (now, json.dumps(clean_payload)),
        )
    return {**clean_payload, "updated_at": now}


def save_scan_event(source: str, scan_type: str, risk_score: int, decision: str, findings: list[dict[str, Any]]) -> None:
    """Persist non-sensitive scan metadata (never raw prompts, secrets, or PII values)."""
    finding_types = sorted({str(item.get("entity_type", "UNKNOWN")) for item in findings})
    with closing(get_connection()) as conn, conn:
        conn.execute(
            """
            INSERT INTO scan_events (
                created_at, source, scan_type,
                risk_score, decision, finding_count,
                finding_types
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                datetime.now(timezone.utc).isoformat(),
                str(source)[:64],
                str(scan_type)[:64],
                int(risk_score),
                str(decision)[:32],
                len(findings),
                json.dumps(finding_types),
            ),
        )


def list_scan_events(limit: int = 50) -> list[dict[str, Any]]:
    """Return recent safe scan metadata records ordered newest first."""
    init_db()
    with closing(get_connection()) as conn, conn:
        rows = conn.execute(
            """
            SELECT * FROM scan_events
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()

    results = []
    for row in rows:
        item = dict(row)
        item["finding_types"] = json.loads(item["finding_types"])
        results.append(item)
    return results


def dashboard_stats() -> dict[str, Any]:
    """Return aggregate scan statistics and risk distribution."""
    init_db()
    with closing(get_connection()) as conn, conn:
        row = conn.execute(
            """
            SELECT
                COUNT(*) AS total_scans,
                SUM(CASE WHEN decision = 'ALLOW' THEN 1 ELSE 0 END) AS allowed,
                SUM(CASE WHEN decision = 'BLOCK' THEN 1 ELSE 0 END) AS blocked,
                SUM(CASE WHEN decision = 'REDACT' THEN 1 ELSE 0 END) AS redacted,
                SUM(CASE WHEN decision = 'WARN' THEN 1 ELSE 0 END) AS warnings,
                AVG(risk_score) AS average_risk,
                SUM(CASE WHEN risk_score < 15 THEN 1 ELSE 0 END) AS risk_low,
                SUM(CASE WHEN risk_score >= 15 AND risk_score < 40 THEN 1 ELSE 0 END) AS risk_medium,
                SUM(CASE WHEN risk_score >= 40 AND risk_score < 70 THEN 1 ELSE 0 END) AS risk_high,
                SUM(CASE WHEN risk_score >= 70 THEN 1 ELSE 0 END) AS risk_critical
            FROM scan_events
            """
        ).fetchone()

    return {
        "total_scans": row["total_scans"] or 0,
        "allowed": row["allowed"] or 0,
        "blocked": row["blocked"] or 0,
        "redacted": row["redacted"] or 0,
        "warnings": row["warnings"] or 0,
        "average_risk": round(row["average_risk"] or 0, 2),
        "risk_distribution": {
            "low": row["risk_low"] or 0,
            "medium": row["risk_medium"] or 0,
            "high": row["risk_high"] or 0,
            "critical": row["risk_critical"] or 0,
        },
    }
