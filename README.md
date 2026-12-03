# LogLens – Security Intelligence Platform

LogLens is a security intelligence platform designed to analyze system logs, detect potential cyber threats, monitor suspicious IP addresses, and manage security incidents through an interactive dashboard.

## Features

- Log analysis and threat detection
- Brute-force attack detection
- SQL injection detection
- Cross-Site Scripting (XSS) detection
- Directory traversal detection
- IP intelligence and watchlist matching
- Security alert generation
- Incident management
- SQLite database integration
- Interactive web dashboard

## Technology Stack

**Backend:** Python, FastAPI

**Frontend:** HTML, CSS, JavaScript

**Database:** SQLite

## Project Structure

```text
LOGLENS/
├── BACKEND/
│   ├── api.py
│   ├── database.py
│   ├── detector.py
│   ├── ip_intelligence.py
│   ├── main.py
│   └── watchlist.json
├── DATA/
│   └── sample_logs.txt
├── FRONTEND/
│   ├── index.html
│   ├── script.js
│   └── style.css
├── requirements.txt
└── README.md
```

## Installation and Execution

1. Clone the repository:

```bash
git clone https://github.com/ravanchakravarthi/loglens-security-platform-2026.git
cd loglens-security-platform-2026
```

2. Install dependencies:

```bash
pip install -r requirements.txt
```

3. Start the backend:

```bash
python -m uvicorn BACKEND.api:app --reload
```

4. Open another terminal and start the frontend:

```bash
cd FRONTEND
python -m http.server 5500
```

5. Open the dashboard:

http://127.0.0.1:5500/index.html

## API Documentation

After starting the backend, visit:

http://127.0.0.1:8000/docs

## Disclaimer

LogLens is an educational cybersecurity project intended for demonstration and defensive security analysis. Sample logs and watchlist entries are provided for testing purposes.