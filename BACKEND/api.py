
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from pathlib import Path

from .database import (
    initialize_database,
    get_stats,
    get_alerts,
    get_logs,
    get_incidents,
    update_incident
)

from .detector import analyze_log
from .ip_intelligence import analyze_ip


# ==========================================
# LOGLENS - SECURITY INTELLIGENCE API
# ==========================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent
FRONTEND_DIR = PROJECT_ROOT / "FRONTEND"

app = FastAPI(
    title="LogLens Security Intelligence API",
    description="Futuristic Threat Monitoring Platform",
    version="2.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"]
)


# ==========================================
# DATABASE INITIALIZATION
# ==========================================

@app.on_event("startup")
def startup():
    initialize_database()


# ==========================================
# REQUEST MODELS
# ==========================================

class LogInput(BaseModel):
    log_message: str


class IncidentUpdate(BaseModel):
    status: str
    assigned_to: str | None = None
    resolution_notes: str | None = None


# ==========================================
# API ROUTES
# ==========================================

@app.get("/api")
def home():
    return {
        "project": "LOGLENS",
        "status": "ONLINE",
        "message": "Security Intelligence API is running"
    }


@app.get("/stats")
def stats():
    return get_stats()


@app.get("/alerts")
def alerts():
    return get_alerts()


@app.get("/logs")
def logs():
    return get_logs()


# ==========================================
# THREAT ANALYSIS
# ==========================================

@app.post("/analyze")
def analyze(data: LogInput):

    if not data.log_message.strip():
        raise HTTPException(
            status_code=400,
            detail="Log message cannot be empty"
        )

    return analyze_log(data.log_message)


# ==========================================
# IP INTELLIGENCE
# ==========================================

@app.get("/ip-intelligence/{ip_address}")
def ip_intelligence_endpoint(ip_address: str):
    return analyze_ip(ip_address)


# ==========================================
# INCIDENT MANAGEMENT
# ==========================================

@app.get("/incidents")
def incidents_endpoint():
    return get_incidents()


@app.put("/incidents/{incident_id}")
def update_incident_endpoint(
    incident_id: int,
    data: IncidentUpdate
):
    try:
        updated = update_incident(
            incident_id,
            data.status,
            data.assigned_to,
            data.resolution_notes
        )

        if not updated:
            raise HTTPException(
                status_code=404,
                detail="Incident not found"
            )

        return {
            "message": "Incident updated successfully",
            "incident_id": incident_id
        }

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )


# ==========================================
# FRONTEND DASHBOARD
# ==========================================

if FRONTEND_DIR.exists():

    app.mount(
        "/dashboard",
        StaticFiles(
            directory=str(FRONTEND_DIR),
            html=True
        ),
        name="dashboard"
    )

else:
    print(
        f"WARNING: Frontend directory not found: {FRONTEND_DIR}"
    )
