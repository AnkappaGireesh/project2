import concurrent.futures
import time
import requests

URL = "http://127.0.0.1:8000/api/v1/scan/text"
WORKERS = 10

def scan(index):
    payload = {
        "text": f"Concurrent scan test {index} contact test{index}@example.com",
        "use_ollama": False,
        "source": "concurrency_audit",
    }

    start = time.perf_counter()

    try:
        response = requests.post(URL, json=payload, timeout=60)
        elapsed = time.perf_counter() - start

        return {
            "test": index,
            "status": response.status_code,
            "seconds": round(elapsed, 3),
        }
    except Exception as exc:
        return {
            "test": index,
            "status": "ERROR",
            "seconds": type(exc).__name__,
        }

print(f"Starting {WORKERS} simultaneous text-scan requests...")

with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as executor:
    results = list(executor.map(scan, range(1, WORKERS + 1)))

for result in results:
    print(result)

print("\nHTTP status summary:")
for status in sorted(set(str(r["status"]) for r in results)):
    count = sum(str(r["status"]) == status for r in results)
    print(f"{status}: {count}")