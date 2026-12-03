
import sqlite3
from pathlib import Path

# ==========================================
# LOGLENS DATABASE CONFIGURATION
# ==========================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
DB_PATH = DATA_DIR / "loglens.db"


def get_connection():
    DATA_DIR.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")

    return connection


# ==========================================
# DATABASE INITIALIZATION
# ==========================================

def initialize_database():
    connection = get_connection()
    cursor = connection.cursor()

    # Security logs
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            log_message TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Security alerts
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address TEXT,
            alert_type TEXT,
            severity TEXT,
            description TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Security incidents
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_id INTEGER UNIQUE,
            status TEXT DEFAULT 'OPEN',
            assigned_to TEXT DEFAULT 'Unassigned',
            resolution_notes TEXT DEFAULT '',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (alert_id) REFERENCES alerts(id)
        )
    """)

    # Create incidents for existing alerts
    cursor.execute("""
        INSERT OR IGNORE INTO incidents (alert_id)
        SELECT id FROM alerts
    """)

    connection.commit()
    connection.close()


# ==========================================
# LOG MANAGEMENT
# ==========================================

def insert_log(message):
    connection = get_connection()

    connection.execute(
        "INSERT INTO logs (log_message) VALUES (?)",
        (message,)
    )

    connection.commit()
    connection.close()


def get_logs():
    connection = get_connection()

    rows = connection.execute("""
        SELECT * FROM logs
        ORDER BY id DESC
        LIMIT 50
    """).fetchall()

    connection.close()

    return [dict(row) for row in rows]


# ==========================================
# ALERT MANAGEMENT
# ==========================================

def insert_alert(ip, alert_type, severity, description):
    connection = get_connection()

    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO alerts
        (ip_address, alert_type, severity, description)
        VALUES (?, ?, ?, ?)
    """, (ip, alert_type, severity, description))

    alert_id = cursor.lastrowid

    # Automatically create an incident
    cursor.execute("""
        INSERT INTO incidents (alert_id)
        VALUES (?)
    """, (alert_id,))

    connection.commit()
    connection.close()


def get_alerts():
    connection = get_connection()

    rows = connection.execute("""
        SELECT * FROM alerts
        ORDER BY id DESC
        LIMIT 50
    """).fetchall()

    connection.close()

    return [dict(row) for row in rows]


# ==========================================
# INCIDENT MANAGEMENT
# ==========================================

def get_incidents():
    connection = get_connection()

    rows = connection.execute("""
        SELECT
            incidents.id AS incident_id,
            incidents.alert_id,
            incidents.status,
            incidents.assigned_to,
            incidents.resolution_notes,
            incidents.created_at AS incident_created_at,
            incidents.updated_at,
            alerts.ip_address,
            alerts.alert_type,
            alerts.severity,
            alerts.description
        FROM incidents
        JOIN alerts ON incidents.alert_id = alerts.id
        ORDER BY incidents.id DESC
        LIMIT 100
    """).fetchall()

    connection.close()

    return [dict(row) for row in rows]


def update_incident(incident_id, status, assigned_to=None,
                    resolution_notes=None):

    allowed_statuses = [
        "OPEN",
        "INVESTIGATING",
        "RESOLVED"
    ]

    if status not in allowed_statuses:
        raise ValueError("Invalid incident status")

    connection = get_connection()

    cursor = connection.cursor()

    cursor.execute("""
        UPDATE incidents
        SET status = ?,
            assigned_to = COALESCE(?, assigned_to),
            resolution_notes = COALESCE(?, resolution_notes),
            updated_at = CURRENT_TIMESTAMP
        WHERE id = ?
    """, (status, assigned_to, resolution_notes, incident_id))

    updated = cursor.rowcount

    connection.commit()
    connection.close()

    return updated > 0


# ==========================================
# SECURITY STATISTICS
# ==========================================

def get_stats():
    connection = get_connection()

    stats = {
        "total_logs": connection.execute(
            "SELECT COUNT(*) FROM logs"
        ).fetchone()[0],

        "total_alerts": connection.execute(
            "SELECT COUNT(*) FROM alerts"
        ).fetchone()[0],

        "high_risk_alerts": connection.execute(
            "SELECT COUNT(*) FROM alerts WHERE severity = 'HIGH'"
        ).fetchone()[0],

        "medium_risk_alerts": connection.execute(
            "SELECT COUNT(*) FROM alerts WHERE severity = 'MEDIUM'"
        ).fetchone()[0]
    }

    connection.close()

    return stats
