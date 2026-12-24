import sqlite3

import pytest

from securepdf import database as db


@pytest.fixture
def test_database(tmp_path, monkeypatch):
    """Use an isolated temporary database for every test."""
    db_path = tmp_path / "test_leakscope.db"
    monkeypatch.setenv("LEAKSCOPE_DB_PATH", str(db_path))
    db.init_db()
    return db_path


def test_connection_closes_after_success(test_database):
    conn = db.get_connection()

    with db.closing(conn) as connection, connection:
        connection.execute(
            "CREATE TABLE IF NOT EXISTS lifecycle_test (id INTEGER)"
        )
        connection.execute(
            "INSERT INTO lifecycle_test (id) VALUES (1)"
        )

    with pytest.raises(sqlite3.ProgrammingError):
        conn.execute("SELECT 1")


def test_connection_closes_and_rolls_back_after_error(test_database):
    conn = db.get_connection()

    with pytest.raises(RuntimeError):
        with db.closing(conn) as connection, connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS rollback_test (id INTEGER)"
            )
            connection.execute(
                "INSERT INTO rollback_test (id) VALUES (1)"
            )
            raise RuntimeError("Simulated database failure")

    with pytest.raises(sqlite3.ProgrammingError):
        conn.execute("SELECT 1")

    with db.closing(db.get_connection()) as connection, connection:
        row = connection.execute(
            "SELECT COUNT(*) FROM rollback_test"
        ).fetchone()

    assert row[0] == 0


def test_database_functions_close_all_connections(
    test_database, monkeypatch
):
    original_get_connection = db.get_connection
    opened_connections = []

    def tracked_get_connection():
        connection = original_get_connection()
        opened_connections.append(connection)
        return connection

    monkeypatch.setattr(db, "get_connection", tracked_get_connection)

    db.init_db()
    db.get_policy()

    db.save_policy({
        "warn_threshold": 15,
        "redact_threshold": 40,
        "block_threshold": 70,
        "fail_closed": True,
        "ollama_enabled": True,
        "category_actions": {},
    })

    db.save_scan_event(
        source="database-test",
        scan_type="text",
        risk_score=45,
        decision="REDACT",
        findings=[{"entity_type": "EMAIL_ADDRESS"}],
    )

    events = db.list_scan_events(limit=10)
    stats = db.dashboard_stats()

    assert len(events) == 1
    assert events[0]["source"] == "database-test"
    assert events[0]["finding_types"] == ["EMAIL_ADDRESS"]
    assert stats["total_scans"] == 1
    assert stats["redacted"] == 1

    assert opened_connections, "No database connections were tracked"

    for connection in opened_connections:
        with pytest.raises(sqlite3.ProgrammingError):
            connection.execute("SELECT 1")
