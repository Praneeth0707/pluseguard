# pluseguard
# 🛡️ PulseGuard — Real-Time API Log & Anomaly Detection Engine

[![Live Demo](https://shields.io)](https://pluseguard-gcatfzr4ycpzkvazm55tfe.streamlit.app/)
![Python](https://shields.io)
![FastAPI](https://shields.io)
![Scikit-Learn](https://shields.io)

**PulseGuard** is a real-time API telemetry and threat-detection engine that monitors incoming server traffic for brute-force login attacks, sudden latency spikes, server crashes (`5xx`), and subtle multivariate traffic anomalies in milliseconds.

🔗 **Live Interactive App:** [https://pluseguard-gcatfzr4ycpzkvazm55tfe.streamlit.app/](https://pluseguard-gcatfzr4ycpzkvazm55tfe.streamlit.app/)

---

## 🏗️ System Architecture

```text
┌──────────────────────────────────────────────────────────────┐
│                     Traffic & Log Sources                    │
│  • Uploaded Server Logs (.csv)                               │
│  • Interactive Traffic & Brute-Force Attack Simulator        │
│  • Async FastAPI REST Ingestion (POST /ingest)               │
└──────────────────────────────┬───────────────────────────────┘
                               │
                               ▼
┌──────────────────────────────────────────────────────────────┐
│                 PulseGuard Detection Engine                  │
│  1. Sliding-Window Rate Limiter (deque • 30 req/min per IP)  │
│  2. Statistical Latency Detector (Rolling Z-Score > 3.0)     │
│  3. HTTP Error Monitor (5xx Server Faults)                   │
│  4. Online ML Outlier Detector (Scikit-Learn IsolationForest)│
└──────────────────────────────┬───────────────────────────────┘
                               │
                               ▼
┌──────────────────────────────────────────────────────────────┐
│                 Real-Time Observability UI                   │
│  • Streamlit Cloud Dashboard (CSV Scan + Live Simulation)    │
│  • FastAPI + WebSocket Live Stream (/ws)                     │
└──────────────────────────────────────────────────────────────┘
```

---

## 🔍 Core Detection Capabilities

| Detection Layer | Technique / Algorithm | Threat Caught |
| :--- | :--- | :--- |
| **Brute-Force Protection** | Per-IP Sliding-Window Rate Limiter (`collections.deque`, 60s window) | Credential stuffing & automated login floods (`> 30 req/min`) |
| **Performance Degradation** | Rolling Z-Score Statistical Analysis (`mean` & `std` over 500 events) | Sudden endpoint latency spikes (`Z > 3.0`) |
| **Service Reliability** | HTTP Status Code Inspection | Backend failures and service outages (`500`, `502`, `503`) |
| **Behavioral Outliers** | Unsupervised `IsolationForest` (`Scikit-Learn`) | Subtle multivariate anomalies (e.g., unusual payload sizes + latency combinations) |

---

## 📂 Project Structure

```text
pluseguard/
├── streamlit_app.py     # Interactive Streamlit dashboard (CSV log scanner + attack simulator)
├── main.py              # Async FastAPI backend & WebSocket real-time streaming server
├── detector.py          # Core sliding-window, Z-score, and Isolation Forest detection engine
├── traffic_sim.py       # Asynchronous HTTP traffic & brute-force attack generator (httpx)
├── requirements.txt     # Project dependencies
└── README.md            # Project documentation
```

---

## 📊 CSV Log Upload Format

You can upload any `.csv` server log file directly on the [live Streamlit dashboard](https://pluseguard-gcatfzr4ycpzkvazm55tfe.streamlit.app/) (or click **Download Demo CSV** in the app) using the following schema:

```csv
ip,endpoint,method,status_code,latency_ms,payload_kb
192.168.1.10,/api/v1/login,POST,200,42.5,1.2
192.168.1.23,/api/v1/checkout,POST,503,1420.5,4.1
45.33.12.99,/api/v1/login,POST,401,21.4,0.8
```

---

## 💻 Local Setup & Execution

### 1. Clone the Repository
```bash
git clone https://github.com
cd pluseguard
```

### 2. Install Dependencies
```bash
python -m venv .venv
source .venv/Scripts/activate   # On Windows Git Bash
pip install -r requirements.txt
```

### 3. Run the Streamlit Dashboard Locally
```bash
streamlit run streamlit_app.py
```

### 4. *(Optional)* Run the FastAPI + WebSocket Backend & Simulator
```bash
# Terminal 1: Start FastAPI server
uvicorn main:app --reload

# Terminal 2: Stream simulated live API traffic
python traffic_sim.py
```

---

## 🛠️ Tech Stack

* **Language:** Python
* **Backend & Streaming:** FastAPI, Uvicorn, WebSockets, HTTPX
* **Machine Learning & Data:** Scikit-Learn (`IsolationForest`), NumPy, Pandas
* **Frontend & Deployment:** Streamlit, Streamlit Community Cloud
