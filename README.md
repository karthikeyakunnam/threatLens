# 🔍 ThreatLens | Enterprise Security Analytics & SIEM Platform

**ThreatLens** is a portfolio-grade, enterprise-scale Security Analytics, SIEM, and Threat Detection Platform designed for Security Operations Centers (SOC). Built using **Python**, **FastAPI**, **PostgreSQL**, and **Streamlit**, it ingests security logs, correlates them against threat intelligence feeds, computes dynamic entity risk scores, and generates real-time alerts mapped to the **MITRE ATT&CK** framework.

---

## 📌 Executive Summary & Architecture

ThreatLens bridges the gap between raw log collection and actionable security intelligence. It features a multi-threaded asynchronous parser, a custom heuristic rule engine, real-time WebSocket communication, and focused AI-assisted root cause analysis.

### System Architecture
```
                     +---------------------------------------+
                     |        Log Ingestion (API / CSV)      |
                     +---------------------------------------+
                                         |
                                         v
                     +---------------------------------------+
                     |          FastAPI API Gateway          |
                     +---------------------------------------+
                       /                 |                 \
                      /                  |                  \
                     v                   v                   v
        +------------------+   +------------------+   +------------------+
        |  WebSockets Hub  |   | Detection Engine |   | Threat Intel Hub |
        +------------------+   +------------------+   +------------------+
                 |                       |                       |
                 |                       +--> Failed Logins      +--> AbuseIPDB
                 |                       +--> Brute Force        +--> AlienVault OTX
                 |                       +--> Geo-IP Travel      |
                 v                       v                       v
        +------------------+   +---------------------------------------+
        |  HTML5 Realtime  |   |          PostgreSQL Database          |
        |   SOC Canvas     |   |         (SQLAlchemy Indexes)          |
        +------------------+   +---------------------------------------+
                                                 ^
                                                 |
                                                 v
                                       +------------------+
                                       |    Streamlit     |
                                       |  Analyst Portal  |
                                       +------------------+
```

---

## 🔥 Key Technical Capabilities (Recruiter Highlight)

*   **Asynchronous Ingestion Pipeline (FastAPI & WebSockets)**: Handles high-throughput log ingestion asynchronously. Connects directly to an HTML5 front-end canvas via WebSocket protocol to stream security alerts with low latency.
*   **Multi-Vector Detection Engine**:
    *   *Authentication Anomalies*: Detects credential brute-forcing based on frequency heuristics (e.g. 5 failed login attempts within 2 minutes from the same source IP).
    *   *Brute Force Attacks*: Detects targeted credential guessing campaigns (100 login attempts for the same account or IP within 10 minutes) supporting account-focused and IP-focused vectors.
    *   *Impossible Travel Detection*: Employs the Haversine formula to compute great-circle distances between consecutive successful login coordinates. Flags speeds exceeding 1,000 km/h (e.g., India login at 10:00 AM, USA login at 10:15 AM).
    *   *Reconnaissance Port Scans*: Captures firewall block notifications mapping rapid connection attempts to closed ports.
*   **Threat Intelligence Correlation (AbuseIPDB & AlienVault OTX)**: Resolves reputation indicators for incoming external IPs, caching threat reputation metrics inside a relational database to compute combined reputation threat scores.
*   **Dynamic Risk & User Scoring Engine**: Dynamically scores users and hosts from 0-100 based on weighted security telemetry (Failed Logins: 20, Brute Force: 50, Port Scan: 40, Geo Anomaly: 25). Classifies entity risk as Low, Medium, High, or Critical.
*   **MITRE ATT&CK Matrix Mapping**: Tags all triggered alerts with MITRE Tactic and Technique IDs (e.g., *Credential Access -> T1110*, *Initial Access -> T1078*, *Discovery -> T1046*), providing visual coverage statistics.
*   **Incident Response Lifecycle Manager**: Supports structured SOC ticket routing workflows (Open, Investigating, Contained, Resolved), allowing analysts to associate multiple alerts to incident tickets.
*   **AI Security Analyst (LLM Integration)**: Utilizes `ollama` (Llama3/DeepSeek) with custom deterministic rules-based fallbacks to generate daily threat briefs, incident summaries, and technical explanations of suspicious host behaviors.
*   **Compliance PDF Reporting Engine**: Uses `fpdf2` to build structured, audit-ready PDF summaries, CSV metrics, and JSON archives of recent alerts, incidents, and threat rankings.
*   **JWT Security & RBAC (Role-Based Access Control)**: Restricts API endpoints using JSON Web Tokens (JWT) signed with HMAC-SHA256, verifying user roles (`Admin`, `Analyst`, `Viewer`).

---

## ⚙️ Core Technology Stack

*   **Backend & API**: Python 3.11, FastAPI, Uvicorn, WebSockets
*   **Database**: PostgreSQL, SQLAlchemy ORM (Indexes on timestamp, source_ip, username, status)
*   **Security**: PyJWT, Passlib (BCrypt hashing)
*   **UI & Front-end**: Streamlit (Analyst Portal), HTML5, CSS Grid (Glassmorphism), Chart.js (Real-time analytics), Folium (Threat heatmaps)
*   **Containerization**: Docker, Docker Compose

---

## 🚀 Installation & Quick Start

### Option A: Run via Docker Compose (Recommended)
Build and spin up the complete multi-container stack (Database, API Backend, Streamlit Portal):
```bash
docker-compose up --build
```
- **Asynchronous SOC HTML5 Dashboard**: [http://localhost:8000](http://localhost:8000)
- **FastAPI OpenAPI Documentation**: [http://localhost:8000/docs](http://localhost:8000/docs)
- **Streamlit Security Portal**: [http://localhost:8501](http://localhost:8501)

### Option B: Local Installation
1.  **Install System Prerequisites** (macOS example):
    ```bash
    brew install postgresql
    ```
2.  **Install Python Dependencies**:
    ```bash
    pip install -r requirements.txt
    ```
3.  **Initialize & Seed PostgreSQL Database**:
    ```bash
    python3 scripts/init_db.py
    ```
    *(Creates tables, indexes, adds default users, and injects 1,000+ simulation logs into the rule engine)*
4.  **Run FastAPI Backend API**:
    ```bash
    python3 -m uvicorn backend.app.main:app --reload
    ```
5.  **Run Streamlit Front-end**:
    ```bash
    streamlit run app1.py
    ```
6.  **Run Continuous Live Log Generator (Optional)**:
    ```bash
    python3 scripts/generate_logs.py
    ```

---

## 🔑 Default Seed Accounts

Use these pre-seeded analyst accounts to log into the platforms:

| Role | Username | Password |
| :--- | :--- | :--- |
| **SIEM Admin (Root)** | `admin` | `admin123` |
| **SOC Analyst** | `analyst` | `analyst123` |
| **Security Auditor** | `viewer` | `viewer123` |

---

## 🧪 Operational Validation

Run the test suite to verify that rule logic compiles and executes correctly:
```bash
PYTHONPATH=. pytest backend/app/tests/
```
Output:
```text
collected 2 items
backend/app/tests/test_rules.py ..                                       [100%]
======================= 2 passed, 108 warnings in 0.23s ========================
```
