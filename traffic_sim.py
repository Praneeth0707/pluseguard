import asyncio
import random
import httpx

ENDPOINTS = ["/api/v1/login", "/api/v1/search", "/api/v1/checkout", "/api/v1/profile"]
NORMAL_IPS = [f"192.168.1.{i}" for i in range(10, 40)]
ATTACKER_IP = "45.33.12.99"


async def run_simulator():
    async with httpx.AsyncClient(timeout=30.0) as client:
        step = 0
        while True:
            step += 1
            if step % 15 == 0:
                for _ in range(42):
                    payload = {
                        "ip": ATTACKER_IP,
                        "endpoint": "/api/v1/login",
                        "method": "POST",
                        "status_code": 401,
                        "latency_ms": round(random.uniform(15, 45), 1),
                        "payload_kb": 0.8,
                    }
                    await client.post("http://127.0.0.1:8000/ingest", json=payload)
            else:
                is_spike = random.random() < 0.06
                payload = {
                    "ip": random.choice(NORMAL_IPS),
                    "endpoint": random.choice(ENDPOINTS),
                    "method": "GET",
                    "status_code": 503 if is_spike else 200,
                    "latency_ms": round(random.uniform(650, 1400) if is_spike else random.uniform(25, 95), 1),
                    "payload_kb": round(random.uniform(1.0, 8.0), 2),
                }
                await client.post("http://127.0.0.1:8000/ingest", json=payload)
            await asyncio.sleep(0.15)


if __name__ == "__main__":
    asyncio.run(run_simulator())
