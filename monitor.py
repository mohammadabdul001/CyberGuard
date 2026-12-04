"""Enhanced system monitor: firewall, network, processes, system resources."""

import os
import platform
import subprocess
import shutil
import json
from pathlib import Path
from datetime import datetime, timezone

import psutil

from threat_detection import detect_threats

BASE_DIR = Path(__file__).resolve().parent
REPORT_DIR = BASE_DIR / "reports"
REPORT_DIR.mkdir(exist_ok=True)


def run_system_command(command, timeout=8):
    """Run a fixed, read-only operating system command."""
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False
        )
        return {
            "available": True,
            "returncode": result.returncode,
            "output": result.stdout.strip(),
            "error": result.stderr.strip()
        }
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        return {
            "available": False,
            "output": "",
            "error": str(exc)
        }


def check_firewall():
    """Check firewall configuration for the current OS."""
    system = platform.system().lower()

    if system == "windows":
        result = run_system_command([
            "powershell", "-NoProfile", "-NonInteractive", "-Command",
            "Get-NetFirewallProfile | Select-Object Name,Enabled | ConvertTo-Json -Compress"
        ])
        if not result["available"] or result["returncode"] != 0:
            return {"status": "unknown", "details": result["error"]}
        try:
            profiles = json.loads(result["output"])
            if isinstance(profiles, dict):
                profiles = [profiles]
            enabled = [p["Name"] for p in profiles if p.get("Enabled") is True]
            disabled = [p["Name"] for p in profiles if p.get("Enabled") is False]
            return {
                "status": (
                    "enabled" if profiles and len(enabled) == len(profiles)
                    else "disabled" if disabled else "unknown"
                ),
                "enabled_profiles": enabled,
                "disabled_profiles": disabled,
                "details": profiles
            }
        except (ValueError, TypeError, KeyError):
            return {"status": "unknown", "details": "Could not interpret firewall response."}

    elif system == "linux":
        if shutil.which("ufw"):
            result = run_system_command(["ufw", "status"])
            if result["available"] and result["returncode"] == 0:
                output = result["output"]
                if "Status: active" in output:
                    return {"status": "enabled", "details": output}
                if "Status: inactive" in output:
                    return {"status": "disabled", "details": output}
        if shutil.which("firewall-cmd"):
            result = run_system_command(["firewall-cmd", "--state"])
            if result["available"] and result["returncode"] == 0:
                state = result["output"].lower()
                return {"status": "enabled" if state == "running" else "disabled", "details": state}
        if shutil.which("nft"):
            result = run_system_command(["nft", "list", "ruleset"])
            if result["available"] and result["returncode"] == 0:
                output = result["output"]
                if output:
                    return {"status": "rules_present", "details": output[:5000]}
                return {"status": "unknown", "details": "No nftables rules returned."}
        return {"status": "unknown", "details": "No supported firewall manager detected."}

    elif system == "darwin":
        if shutil.which("pfctl"):
            result = run_system_command(["pfctl", "-s", "info"])
            if result["available"]:
                output = result["output"] + result["error"]
                if "Status: Enabled" in output:
                    return {"status": "enabled", "details": output}
                if "Status: Disabled" in output:
                    return {"status": "disabled", "details": output}
                return {"status": "unknown", "details": output}
        return {"status": "unknown", "details": "pfctl is not available."}

    return {"status": "unknown", "details": "Operating system not supported."}


def get_process_name(pid):
    """Get process name safely."""
    if pid is None:
        return "Unknown"
    try:
        return psutil.Process(pid).name()
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return "Unknown"


def format_address(address):
    """Convert socket address to readable dict."""
    if not address:
        return None
    try:
        return {"ip": address.ip, "port": address.port}
    except AttributeError:
        return {"ip": address[0], "port": address[1]}


def scan_network_connections():
    """Inspect active network sockets."""
    connections = []
    try:
        network_connections = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, OSError) as exc:
        return {
            "status": "partial",
            "error": str(exc),
            "connections": [],
            "listening": [],
            "established": []
        }

    for conn in network_connections:
        local = format_address(conn.laddr)
        remote = format_address(conn.raddr)

        if conn.type == 1:
            protocol = "TCP"
        elif conn.type == 2:
            protocol = "UDP"
        else:
            protocol = "Other"

        process_name = get_process_name(conn.pid)

        if conn.status == "LISTEN":
            category = "Listening"
        elif conn.status == "ESTABLISHED":
            category = "Established"
        elif conn.status == "SYN_RECV":
            category = "Inbound handshake"
        elif remote:
            category = "Remote endpoint present"
        else:
            category = conn.status or "Unknown"

        record = {
            "protocol": protocol,
            "category": category,
            "status": conn.status,
            "local": local,
            "remote": remote,
            "pid": conn.pid,
            "process": process_name
        }
        connections.append(record)

    listening = [i for i in connections if i["category"] == "Listening"]
    established = [i for i in connections if i["category"] == "Established"]

    return {
        "status": "success",
        "connections": connections[:200],
        "listening": listening,
        "established": established
    }


def check_system_resources():
    """Check basic system health."""
    return {
        "cpu_percent": psutil.cpu_percent(interval=0.3),
        "memory_percent": psutil.virtual_memory().percent,
        "disk_percent": psutil.disk_usage(str(BASE_DIR.anchor)).percent,
        "hostname": platform.node(),
        "operating_system": platform.platform()
    }


def get_network_io_stats():
    """Aggregate network I/O counters."""
    counters = psutil.net_io_counters()
    return {
        "bytes_sent": counters.bytes_sent,
        "bytes_recv": counters.bytes_recv,
        "packets_sent": counters.packets_sent,
        "packets_recv": counters.packets_recv,
    }


def get_process_list():
    """Return running processes with metrics."""
    processes = []
    for proc in psutil.process_iter(
        ["pid", "name", "username", "cpu_percent", "memory_percent", "status"]
    ):
        try:
            info = proc.info
            processes.append({
                "pid": info.get("pid"),
                "name": info.get("name") or "Unknown",
                "user": info.get("username") or "Unknown",
                "cpu": round(info.get("cpu_percent") or 0.0, 1),
                "memory": round(info.get("memory_percent") or 0.0, 1),
                "status": info.get("status") or "unknown",
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    processes.sort(key=lambda p: p["cpu"], reverse=True)
    return processes[:50]


def generate_warnings(firewall, network):
    """Generate cautious security warnings."""
    warnings = []
    if firewall["status"] == "disabled":
        warnings.append({
            "severity": "high",
            "category": "firewall",
            "message": "Firewall appears to be disabled."
        })
    elif firewall["status"] == "unknown":
        warnings.append({
            "severity": "medium",
            "category": "firewall",
            "message": "Firewall status could not be verified."
        })
    elif firewall["status"] == "rules_present":
        warnings.append({
            "severity": "info",
            "category": "firewall",
            "message": "Firewall rules found; active enforcement not verified."
        })

    if network["status"] != "success":
        warnings.append({
            "severity": "medium",
            "category": "network",
            "message": "Some network connection information could not be accessed."
        })

    if len(network["listening"]) > 20:
        warnings.append({
            "severity": "medium",
            "category": "network",
            "message": "More than 20 listening sockets detected. Review exposed services."
        })

    return warnings


def run_security_scan():
    """Run a full defensive security scan."""
    firewall = check_firewall()
    network = scan_network_connections()
    resources = check_system_resources()
    process_list = get_process_list()
    warnings = generate_warnings(firewall, network)
    threats = detect_threats(network.get("connections", []), process_list=process_list)

    for threat in threats.get("threats", []):
        warnings.append({
            "severity": threat["severity"],
            "category": "threat",
            "message": threat["reason"],
        })

    return {
        "scan_time": datetime.now(timezone.utc).isoformat(),
        "firewall": firewall,
        "network": network,
        "resources": resources,
        "threats": threats,
        "summary": {
            "total_connections": len(network["connections"]),
            "listening_ports": len(network["listening"]),
            "established_connections": len(network["established"]),
            "warnings": len(warnings),
            "threats": threats.get("total_threats", 0),
        },
        "warnings": warnings,
    }


def save_report(report):
    """Save scan report as timestamped JSON."""
    filename = (
        "security_scan_"
        + datetime.now().strftime("%Y%m%d_%H%M%S")
        + ".json"
    )
    report_path = REPORT_DIR / filename
    with open(report_path, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)
    return filename
