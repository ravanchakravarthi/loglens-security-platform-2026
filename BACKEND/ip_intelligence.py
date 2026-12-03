
import ipaddress
import json
import re
from pathlib import Path


# ==========================================
# LOGLENS - LOCAL IP INTELLIGENCE
# ==========================================

BACKEND_DIR = Path(__file__).resolve().parent
WATCHLIST_PATH = BACKEND_DIR / "watchlist.json"

IPV4_PATTERN = re.compile(
    r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])"
)


def extract_ipv4(log_message):
    """Extract IPv4-looking addresses from a log message."""

    return IPV4_PATTERN.findall(log_message)


def load_watchlist():
    """Load local suspicious IP entries."""

    if not WATCHLIST_PATH.exists():
        return {}

    try:
        with WATCHLIST_PATH.open("r", encoding="utf-8") as file:
            data = json.load(file)

        return data if isinstance(data, dict) else {}

    except (OSError, json.JSONDecodeError):
        return {}


def classify_ip(ip_address):
    """Validate and classify an IPv4 address."""

    try:
        address = ipaddress.ip_address(ip_address)

        if address.version != 4:
            return {
                "ip_address": ip_address,
                "valid": False,
                "classification": "INVALID",
                "message": "Only IPv4 addresses are supported."
            }

        if address.is_loopback:
            category = "LOOPBACK"
        elif address.is_link_local:
            category = "LINK-LOCAL"
        elif address.is_multicast:
            category = "MULTICAST"
        elif address.is_unspecified:
            category = "UNSPECIFIED"
        elif address.is_reserved:
            category = "RESERVED"
        elif address.is_private:
            category = "PRIVATE"
        elif address.is_global:
            category = "PUBLIC"
        else:
            category = "SPECIAL-PURPOSE"

        return {
            "ip_address": str(address),
            "valid": True,
            "classification": category,
            "is_private": address.is_private,
            "is_global": address.is_global,
            "is_loopback": address.is_loopback,
            "is_link_local": address.is_link_local,
            "is_reserved": address.is_reserved
        }

    except ValueError:
        return {
            "ip_address": ip_address,
            "valid": False,
            "classification": "INVALID",
            "message": "Invalid IPv4 address."
        }


def analyze_ip(ip_address):
    """Classify IP and check local watchlist."""

    result = classify_ip(ip_address)

    if not result["valid"]:
        result["watchlist_status"] = "NOT_CHECKED"
        return result

    watchlist = load_watchlist()
    entry = watchlist.get(result["ip_address"])

    if entry is not None:
        result["watchlist_status"] = "MATCH"
        result["watchlist_details"] = entry
    else:
        result["watchlist_status"] = "NOT_LISTED"

    return result
