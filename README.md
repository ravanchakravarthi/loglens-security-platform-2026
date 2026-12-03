# 🛡️ LogLens – Security Intelligence Platform

**A Python-based security intelligence platform for log analysis, threat detection, IP intelligence, and incident management.**

LogLens is a cybersecurity monitoring platform designed to analyze system logs, identify suspicious activities, detect potential cyber threats, and manage security incidents through an interactive web dashboard.

## 🚀 Key Features

- **Log Analysis:** Analyze system logs to identify suspicious activities.
- **Brute Force Detection:** Identify repeated failed login attempts.
- **SQL Injection Detection:** Detect suspicious SQL injection patterns.
- **XSS Detection:** Identify potential Cross-Site Scripting attempts.
- **Directory Traversal Detection:** Identify suspicious directory traversal patterns.
- **IP Intelligence:** Analyze IP addresses and check them against a watchlist.
- **Security Alerts:** Generate alerts when suspicious activity is detected.
- **Incident Management:** Track and manage detected security incidents.
- **Database Integration:** Store logs and security information using SQLite.
- **Interactive Dashboard:** Monitor security activity through a web interface.

## 🧰 Technology Stack

| Component | Technologies |
|---|---|
| Backend | Python, FastAPI |
| Frontend | HTML, CSS, JavaScript |
| Database | SQLite |
| API Documentation | FastAPI / Swagger UI |

## 📂 Project Structure

```text
LOGLENS/
│
├── BACKEND/
│   ├── __init__.py
│   ├── api.py
│   ├── database.py
│   ├── detector.py
│   ├── ip_intelligence.py
│   ├── main.py
│   └── watchlist.json
│
├── DATA/
│   └── sample_logs.txt
│
├── FRONTEND/
│   ├── index.html
│   ├── script.js
│   └── style.css
│
├── .gitignore
├── requirements.txt
└── README.md
```

## ⚙️ Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/ravanchakravarthi/loglens-security-platform-2026.git
```

### 2. Navigate to the project directory

```bash
cd loglens-security-platform-2026