
import re
from urllib.parse import unquote

from .database import insert_log, insert_alert
from .ip_intelligence import extract_ipv4, analyze_ip


# ==========================================
# LOGLENS - THREAT DETECTION ENGINE
# ==========================================

THREAT_RULES = [
    {
        "name": "BRUTE FORCE",
        "patterns": [
            r"failed login",
            r"authentication failed",
            r"multiple login attempts",
            r"login failures"
        ],
        "severity": "HIGH",
        "description": "Repeated failed authentication attempts detected."
    },
    {
        "name": "SQL INJECTION",
        "patterns": [
            r"union\s+select",
            r"or\s+1\s*=\s*1",
            r"\bor\s+['\"]?1['\"]?\s*=\s*['\"]?1['\"]?",
            r"drop\s+table",
            r"select\s+.*\s+from"
        ],
        "severity": "HIGH",
        "description": "Possible SQL injection pattern detected."
    },
    {
        "name": "DIRECTORY TRAVERSAL",
        "patterns": [
            r"\.\.[\\/]",
            r"/etc/passwd",
            r"/etc/shadow",
            r"boot\.ini",
            r"windows[\\/]+win\.ini"
        ],
        "severity": "HIGH",
        "description": "Possible directory traversal attempt detected."
    },
    {
        "name": "XSS ATTACK",
        "patterns": [
            r"<script",
            r"javascript:",
            r"onerror\s*=",
            r"onload\s*="
        ],
        "severity": "HIGH",
        "description": "Possible cross-site scripting pattern detected."
    },
    {
        "name": "PORT SCANNING",
        "patterns": [
            r"port scan",
            r"multiple ports",
            r"\bnmap\b",
            r"syn scan"
        ],
        "severity": "MEDIUM",
        "description": "Possible port scanning activity detected."
    },
    {
        "name": "COMMAND EXECUTION",
        "patterns": [
            r";\s*whoami",
            r";\s*cat\s+/etc/passwd",
            r"powershell\s+-enc",
            r"cmd\.exe",
            r"/bin/sh",
            r"/bin/bash"
        ],
        "severity": "HIGH",
        "description": "Possible suspicious command execution detected."
    }
]


# ==========================================
# MULTI-LAYER URL DECODING
# ==========================================

def decode_log(log_message):

    decoded_versions = [log_message]
    current_log = log_message

    for _ in range(3):

        decoded_log = unquote(current_log)

        if decoded_log == current_log:
            break

        decoded_versions.append(decoded_log)
        current_log = decoded_log

    return decoded_versions


# ==========================================
# THREAT ANALYSIS
# ==========================================

def analyze_log(log_message):

    # Save original incoming log
    insert_log(log_message)

    detected_threats = []
    threat_details = []

    # Decode original and encoded log versions
    log_versions = decode_log(log_message)

    # Analyze every threat category
    for rule in THREAT_RULES:

        threat_found = False

        for log_version in log_versions:

            for pattern in rule["patterns"]:

                if re.search(
                    pattern,
                    log_version,
                    re.IGNORECASE
                ):
                    threat_found = True
                    break

            if threat_found:
                break

        if threat_found:

            detected_threats.append(rule["name"])

            threat_details.append({
                "name": rule["name"],
                "severity": rule["severity"],
                "description": rule["description"]
            })

    # ======================================
    # IP INTELLIGENCE ANALYSIS
    # ======================================

    ip_addresses = extract_ipv4(log_message)

    ip_intelligence = []

    for ip_address in dict.fromkeys(ip_addresses):

        intelligence = analyze_ip(ip_address)

        ip_intelligence.append(intelligence)

        # A watchlist match generates a separate threat finding.
        if intelligence["watchlist_status"] == "MATCH":

            detected_threats.append("WATCHLIST IP MATCH")

            threat_details.append({
                "name": "WATCHLIST IP MATCH",
                "severity": "HIGH",
                "description": "Source IP matched a local watchlist entry.",
                "ip_address": ip_address
            })

            insert_alert(
                ip_address,
                "WATCHLIST IP MATCH",
                "HIGH",
                "Source IP matched a local watchlist entry."
            )

    # ======================================
    # SAVE DETECTED ATTACK ALERTS
    # ======================================

    primary_ip = ip_addresses[0] if ip_addresses else "Unknown"

    for detail in threat_details:

        if detail["name"] == "WATCHLIST IP MATCH":
            continue

        insert_alert(
            primary_ip,
            detail["name"],
            detail["severity"],
            detail["description"]
        )

    return {
        "message": log_message,
        "threats_detected": detected_threats,
        "threat_details": threat_details,
        "is_suspicious": len(detected_threats) > 0,
        "ip_intelligence": ip_intelligence
    }
