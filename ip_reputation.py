"""IP reputation checker using AbuseIPDB or VirusTotal."""

import os
from dotenv import load_dotenv
from pathlib import Path

load_dotenv()

ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")


def _is_valid_ip(ip):
    """Basic IPv4 validation."""
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(p) <= 255 for p in parts)
    except (ValueError, TypeError):
        return False


def check_ip_reputation(ip):
    """Check IP reputation. Returns dict with score and source."""
    if not ip or not _is_valid_ip(ip):
        return {
            "ip": ip or "",
            "reputation": "invalid",
            "score": 0,
            "source": "local",
            "details": "Invalid IP address format.",
            "local": True,
        }

    # Try AbuseIPDB
    if ABUSEIPDB_API_KEY:
        try:
            import requests
            response = requests.get(
                "https://api.abuseipdb.com/api/v2/check",
                params={"ipAddress": ip, "maxAgeInDays": 90},
                headers={"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"},
                timeout=10,
            )
            if response.status_code == 200:
                data = response.json().get("data", {})
                score = data.get("abuseConfidenceScore", 0)
                reputation = "clean"
                if score >= 75:
                    reputation = "malicious"
                elif score >= 25:
                    reputation = "suspicious"
                return {
                    "ip": ip,
                    "reputation": reputation,
                    "score": score,
                    "source": "AbuseIPDB",
                    "details": data,
                    "local": False,
                }
        except Exception as exc:
            return {
                "ip": ip,
                "reputation": "error",
                "score": 0,
                "source": "AbuseIPDB",
                "details": str(exc),
                "local": False,
            }

    # Try VirusTotal
    if VIRUSTOTAL_API_KEY:
        try:
            import requests
            response = requests.get(
                f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                headers={"x-apikey": VIRUSTOTAL_API_KEY},
                timeout=10,
            )
            if response.status_code == 200:
                data = response.json().get("data", {}).get("attributes", {})
                stats = data.get("last_analysis_stats", {})
                malicious = stats.get("malicious", 0)
                suspicious = stats.get("suspicious", 0)
                score = min(100, (malicious * 20) + (suspicious * 5))
                reputation = "clean"
                if malicious > 0:
                    reputation = "malicious"
                elif suspicious > 0:
                    reputation = "suspicious"
                return {
                    "ip": ip,
                    "reputation": reputation,
                    "score": score,
                    "source": "VirusTotal",
                    "details": data,
                    "local": False,
                }
        except Exception as exc:
            return {
                "ip": ip,
                "reputation": "error",
                "score": 0,
                "source": "VirusTotal",
                "details": str(exc),
                "local": False,
            }

    # Fallback: local heuristic (no API key)
    return {
        "ip": ip,
        "reputation": "unknown",
        "score": 0,
        "source": "local",
        "details": "No threat-intelligence API key configured. Cannot verify reputation remotely.",
        "local": True,
    }
