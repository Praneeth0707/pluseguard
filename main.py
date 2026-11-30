import asyncio
from collections import deque
import json
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from detector import PulseGuardEngine

app = FastAPI(title="PulseGuard | Real-Time Log & Anomaly Detection Engine", version="1.0.0")
engine = PulseGuardEngine(window_seconds=60, rate_limit_per_min=35)
recent_alerts: deque = deque(maxlen=30)
active_sockets: set[WebSocket] = set()


class LogEvent(BaseModel):
    ip: str
    endpoint: str
    method: str = "GET"
    status_code: int
    latency_ms: float
    payload_kb: float = 1.2


async def broadcast(payload: dict):
    dead = []
    msg = json.dumps(payload)
    for ws in active_sockets:
        try:
            await ws.send_text(msg)
        except Exception:
            dead.append(ws)
    for ws in dead:
        active_sockets.discard(ws)


@app.post("/ingest")
async def ingest_log(log: LogEvent):
    enriched = engine.analyze_event(log.model_dump())
    if enriched["is_anomaly"]:
        recent_alerts.appendleft(enriched)
    await broadcast({
        "event": enriched,
        "stats": {
            "total_events": engine.total_events,
            "total_anomalies": engine.total_anomalies,
            "active_ips": len(engine.ip_windows),
        },
    })
    return {"status": "processed", "anomaly": enriched["is_anomaly"], "reasons": enriched["reasons"]}


@app.get("/metrics")
async def get_metrics():
    return {
        "total_events": engine.total_events,
        "total_anomalies": engine.total_anomalies,
        "recent_alerts": list(recent_alerts),
    }


@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket):
    await ws.accept()
    active_sockets.add(ws)
    try:
        while True:
            await asyncio.sleep(10)
    except WebSocketDisconnect:
        active_sockets.discard(ws)


@app.get("/", response_class=HTMLResponse)
async def dashboard():
    return """<!DOCTYPE html>
<html>
<head>
  <title>PulseGuard | Real-Time Anomaly Engine</title>
  <style>
    body { font-family: Inter, Arial, sans-serif; background: #070b19; color: #f1f5f9; margin: 0; padding: 24px; }
    h1 { color: #38bdf8; margin-bottom: 4px; }
    .sub { color: #94a3b8; margin-bottom: 20px; }
    .grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; margin-bottom: 20px; }
    .card { background: #0f172a; border: 1px solid #1e293b; border-radius: 12px; padding: 16px; }
    .num { font-size: 2rem; font-weight: 800; color: #a5b4fc; }
    .alert-num { color: #f87171; }
    table { width: 100%; border-collapse: collapse; background: #0f172a; border-radius: 12px; overflow: hidden; }
    th, td { padding: 10px 12px; text-align: left; border-bottom: 1px solid #1e293b; font-size: 0.9rem; }
    th { background: #1e293b; color: #38bdf8; }
    .bad { background: rgba(239, 68, 68, 0.16); color: #fca5a5; }
  </style>
</head>
<body>
  <h1>PulseGuard — Real-Time API Log & Anomaly Engine</h1>
  <div class="sub">FastAPI • Async WebSockets • Sliding-Window Rate Limiter • Z-Score + Isolation Forest ML</div>
  <div class="grid">
    <div class="card"><div>Total Events Ingested</div><div class="num" id="ev">0</div></div>
    <div class="card"><div>Anomalies Blocked / Flagged</div><div class="num alert-num" id="an">0</div></div>
    <div class="card"><div>Tracked Unique IPs</div><div class="num" id="ip">0</div></div>
  </div>
  <table>
    <thead><tr><th>Time</th><th>IP</th><th>Endpoint</th><th>Status</th><th>Latency</th><th>Req/Min</th><th>Detection Status</th></tr></thead>
    <tbody id="feed"></tbody>
  </table>
  <script>
    const proto = location.protocol === "https:" ? "wss" : "ws";
    const ws = new WebSocket(`${proto}://${location.host}/ws`);
    ws.onmessage = (msg) => {
      const data = JSON.parse(msg.data);
      document.getElementById("ev").innerText = data.stats.total_events;
      document.getElementById("an").innerText = data.stats.total_anomalies;
      document.getElementById("ip").innerText = data.stats.active_ips;
      const e = data.event;
      const row = document.createElement("tr");
      if (e.is_anomaly) row.className = "bad";
      row.innerHTML = `<td>${e.timestamp}</td><td>${e.ip}</td><td>${e.method} ${e.endpoint}</td><td>${e.status_code}</td><td>${e.latency_ms} ms</td><td>${e.req_per_min}</td><td>${e.is_anomaly ? "ALERT: " + e.reasons.join(", ") : "Normal"}</td>`;
      const feed = document.getElementById("feed");
      feed.prepend(row);
      if (feed.children.length > 25) feed.removeChild(feed.lastChild);
    };
  </script>
</body>
</html>"""
