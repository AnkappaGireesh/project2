import sqlite3
from securepdf.database import _resolved_db_path

db_path = _resolved_db_path()

print("Database path:", db_path)
print("Database exists:", db_path.exists())

if db_path.exists():
    print("Database size:", round(db_path.stat().st_size / (1024 * 1024), 3), "MB")

    uri = db_path.resolve().as_uri() + "?mode=ro"

    with sqlite3.connect(uri, uri=True) as conn:
        count = conn.execute(
            "SELECT COUNT(*) FROM scan_events"
        ).fetchone()[0]

        oldest, newest = conn.execute(
            "SELECT MIN(created_at), MAX(created_at) FROM scan_events"
        ).fetchone()

        print("Total scan records:", count)
        print("Oldest record:", oldest)
        print("Newest record:", newest)

        print("SQLite journal mode:",
              conn.execute("PRAGMA journal_mode").fetchone()[0])
else:
    print("Database file not found.")
