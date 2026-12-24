import gc
import sqlite3
from securepdf.database import get_connection

connections = []

for _ in range(5):
    conn = get_connection()
    connections.append(conn)

print("Connections created:", len(connections))

for index, conn in enumerate(connections, 1):
    print(f"Connection {index} initially closed:", conn is None)

for conn in connections:
    conn.close()

print("All test connections explicitly closed.")

gc.collect()
