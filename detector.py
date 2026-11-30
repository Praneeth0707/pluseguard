from collections import deque
import time
import numpy as np
from sklearn.ensemble import IsolationForest


class PulseGuardEngine:
    def __init__(self, window_seconds: int = 60, rate_limit_per_min: int = 40):
        self.window_seconds = window_seconds
        self.rate_limit = rate_limit_per_min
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
        ip = event["ip"]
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
            "reasons": reasons,
        }
