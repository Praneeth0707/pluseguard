import time
import random
from collections import deque
import numpy as np
import pandas as pd
import streamlit as st
from sklearn.ensemble import IsolationForest


class PulseGuardEngine:
    def __init__(self, rate_limit: int = 30, window_seconds: int = 60):
        self.rate_limit = rate_limit
        self.window_seconds = window_seconds
        self.ip_windows: dict[str, deque] = {}
        self.latency_history: deque = deque(maxlen=500)
        self.feature_buffer: deque = deque(maxlen=300)
        self.model = IsolationForest(contamination=0.08, random_state=42)
        self.is_trained = False
        self.total_events = 0
        self.total_anomalies = 0

    def check_rate_limit(self, ip: str, now: float) -> tuple[bool, int]:
        q = self.ip_windows.setdefault(ip, deque())
        cutoff = now - self.window_seconds
        while q and q[0] < cutoff:
            q.popleft()
        q.append(now)
        count = len(q)
        return count > self.rate_limit, count

    def analyze_event(self, event: dict) -> dict:
        now = time.time()
        self.total_events += 1
        ip = str(event["ip"])
        latency = float(event["latency_ms"])
        status = int(event["status_code"])
        payload_kb = float(event.get("payload_kb", 1.0))

        is_rate_limited, req_per_min = self.check_rate_limit(ip, now)

        z_score = 0.0
        if len(self.latency_history) >= 20:
            arr = np.array(self.latency_history)
            mean, std = float(arr.mean()), float(arr.std())
            if std > 1e-6:
                z_score = (latency - mean) / std
        self.latency_history.append(latency)

        vec = [latency, float(status), float(req_per_min), payload_kb]
        self.feature_buffer.append(vec)
        ml_anomaly = False
        if len(self.feature_buffer) >= 50:
            if self.total_events % 25 == 0 or not self.is_trained:
                self.model.fit(np.array(self.feature_buffer))
                self.is_trained = True
            pred = self.model.predict([vec])
            ml_anomaly = bool(pred[0] == -1)

        reasons = []
        if is_rate_limited:
            reasons.append(f"Brute-Force/Rate Limit ({req_per_min} req/min)")
        if z_score > 3.0:
            reasons.append(f"Latency Spike (Z={z_score:.1f}s)")
        if status >= 500:
            reasons.append(f"Server Error ({status})")
        if ml_anomaly and not reasons:
            reasons.append("IsolationForest Multivariate Outlier")

        is_anomaly = len(reasons) > 0
        if is_anomaly:
            self.total_anomalies += 1

        return {
            **event,
            "timestamp": time.strftime("%H:%M:%S"),
            "req_per_min": req_per_min,
            "z_score": round(z_score, 2),
            "is_anomaly": is_anomaly,
            "reasons": ", ".join(reasons) if reasons else "Normal",
        }


def make_demo_csv() -> bytes:
    rows = []
    endpoints = ["/api/v1/login", "/api/v1/search", "/api/v1/checkout", "/api/v1/profile"]
    for i in range(60):
        is_spike = i in (28, 44, 53)
        rows.append({
            "ip": f"192.168.1.{10 + (i % 20)}",
            "endpoint": "/api/v1/checkout" if is_spike else random.choice(endpoints),
            "method": "GET",
            "status_code": 503 if is_spike else 200,
            "latency_ms": 1350.0 if is_spike else round(random.uniform(30, 85), 1),
            "payload_kb": 2.4,
        })
    for _ in range(40):
        rows.append({
            "ip": "45.33.12.99",
            "endpoint": "/api/v1/login",
            "method": "POST",
            "status_code": 401,
            "latency_ms": 21.5,
            "payload_kb": 0.8,
        })
    return pd.DataFrame(rows).to_csv(index=False).encode("utf-8")


st.set_page_config(page_title="PulseGuard | Real-Time Anomaly Engine", layout="wide")
st.title("PulseGuard — Real-Time API Log & Anomaly Detection Engine")
st.caption("Sliding-Window Rate Limiter • Z-Score Latency Spike Detection • Isolation Forest ML")

if "engine" not in st.session_state:
    st.session_state.engine = PulseGuardEngine()
    st.session_state.logs = []

# --- CSV Upload & Demo File Section ---
u1, u2 = st.columns([3, 1])
with u1:
    uploaded = st.file_uploader("Upload Server Log CSV (columns: ip, endpoint, method, status_code, latency_ms, payload_kb)", type=["csv"])
with u2:
    st.write("")
    st.write("")
    st.download_button("Download Demo CSV (100 rows)", data=make_demo_csv(), file_name="demo_server_logs.csv", mime="text/csv", use_container_width=True)

if uploaded is not None:
    if st.button("Scan Uploaded CSV File", type="primary"):
        df_in = pd.read_csv(uploaded)
        required = {"ip", "endpoint", "method", "status_code", "latency_ms"}
        if not required.issubset(df_in.columns):
            st.error(f"CSV must contain columns: {', '.join(sorted(required))}")
        else:
            for row in df_in.to_dict(orient="records"):
                st.session_state.logs.insert(0, st.session_state.engine.analyze_event(row))
            st.success(f"Scanned {len(df_in)} log rows from {uploaded.name}!")

st.divider()

# --- Live Simulation Buttons ---
col1, col2, col3 = st.columns(3)
with col1:
    if st.button("Simulate Normal + Spike Traffic (+25)", use_container_width=True):
        endpoints = ["/api/v1/login", "/api/v1/search", "/api/v1/checkout", "/api/v1/profile"]
        ips = [f"192.168.1.{i}" for i in range(10, 35)]
        for _ in range(25):
            is_spike = random.random() < 0.12
            event = {
                "ip": random.choice(ips),
                "endpoint": random.choice(endpoints),
                "method": "GET",
                "status_code": 503 if is_spike else 200,
                "latency_ms": round(random.uniform(650, 1400) if is_spike else random.uniform(25, 95), 1),
                "payload_kb": round(random.uniform(1.0, 8.0), 2),
            }
            st.session_state.logs.insert(0, st.session_state.engine.analyze_event(event))

with col2:
    if st.button("Simulate Brute-Force IP Attack (+45)", type="primary", use_container_width=True):
        for _ in range(45):
            event = {
                "ip": "45.33.12.99",
                "endpoint": "/api/v1/login",
                "method": "POST",
                "status_code": 401,
                "latency_ms": round(random.uniform(15, 45), 1),
                "payload_kb": 0.8,
            }
            st.session_state.logs.insert(0, st.session_state.engine.analyze_event(event))

with col3:
    if st.button("Reset Logs", use_container_width=True):
        st.session_state.engine = PulseGuardEngine()
        st.session_state.logs = []

st.session_state.logs = st.session_state.logs[:150]
eng = st.session_state.engine

m1, m2, m3 = st.columns(3)
m1.metric("Total Events Processed", eng.total_events)
m2.metric("Anomalies Detected", eng.total_anomalies)
rate = round((eng.total_anomalies / eng.total_events) * 100, 1) if eng.total_events else 0.0
m3.metric("Anomaly Rate", f"{rate}%")

if st.session_state.logs:
    df = pd.DataFrame(st.session_state.logs)
    st.dataframe(
        df[["timestamp", "ip", "method", "endpoint", "status_code", "latency_ms", "req_per_min", "z_score", "is_anomaly", "reasons"]],
        use_container_width=True,
    )
else:
    st.info("Upload a CSV log file above or click a simulation button to analyze API traffic.")
