"""Threat detection for suspicious network connections and processes."""

from datetime import datetime, timezone

# Ports commonly associated with malware or unwanted remote access
SUSPICIOUS_PORTS = {4444, 31337, 12345, 27374, 6667, 1337, 1234, 5555, 8080}

# Common system process names that are generally expected
KNOWN_SYSTEM_PROCESSES = {
    "System Idle Process", "System", "Registry", "smss.exe", "csrss.exe",
    "wininit.exe", "services.exe", "lsass.exe", "svchost.exe", "spoolsv.exe",
    "dwm.exe", "explorer.exe", "taskhost.exe", "conhost.exe", "ctfmon.exe",
    "searchindexer.exe", "audiodg.exe", "fontdrvhost.exe", "msmpeng.exe",
    "NisSrv.exe", "WmiPrvSE.exe", "spool.exe", "dbgview.exe"
}


def _is_private_ip(ip):
    """Return True if IP is private/local."""
    if not ip:
        return False
    parts = ip.split(".")
    if len(parts) != 4:
        return ip in ("::1", "127.0.0.1", "localhost")
    try:
        first = int(parts[0])
        second = int(parts[1])
    except (ValueError, TypeError):
        return False
    if first == 10:
        return True
    if first == 172 and 16 <= second <= 31:
        return True
    if first == 192 and second == 168:
        return True
    if ip == "127.0.0.1":
        return True
    return False


def detect_threats(connections, process_list=None):
    """Inspect connections for suspicious indicators."""
    threats = []
    process_list = process_list or []
    process_by_pid = {p.get("pid"): p.get("name", "Unknown") for p in process_list}

    for conn in connections:
        remote = conn.get("remote") or {}
        local = conn.get("local") or {}
        remote_ip = remote.get("ip")
        remote_port = remote.get("port")
        local_port = local.get("port") if local else None
        pid = conn.get("pid")
        process_name = process_by_pid.get(pid, "Unknown")
        category = conn.get("category", "")
        status = conn.get("status", "")
        protocol = conn.get("protocol", "Unknown")

        reason = None
        severity = "low"

        if remote_port in SUSPICIOUS_PORTS:
            reason = f"Connection to suspicious port {remote_port}"
            severity = "high"
        elif (
            remote_ip
            and not _is_private_ip(remote_ip)
            and remote_port
            and remote_port > 49152
            and category == "Established"
        ):
            reason = f"Outbound connection to public IP {remote_ip}:{remote_port} on ephemeral port"
            severity = "medium"
        elif category == "Listening" and local_port in SUSPICIOUS_PORTS:
            reason = f"Listening on suspicious port {local_port}"
            severity = "high"
        elif (
            category == "Listening"
            and local.get("ip")
            and local.get("ip") not in ("127.0.0.1", "0.0.0.0", "::")
            and not _is_private_ip(local.get("ip"))
        ):
            reason = f"Listening on public interface {local.get('ip')}:{local_port}"
            severity = "medium"

        if reason:
            threats.append({
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "severity": severity,
                "category": "network",
                "reason": reason,
                "protocol": protocol,
                "local_ip": local.get("ip") if local else None,
                "local_port": local_port,
                "remote_ip": remote_ip,
                "remote_port": remote_port,
                "pid": pid,
                "process": process_name,
                "status": status,
            })

    return {
        "scan_time": datetime.now(timezone.utc).isoformat(),
        "total_threats": len(threats),
        "threats": threats,
    }


def explain_threat(threat):
    """Return plain-language explanation for a threat."""
    explanations = {
        "high": (
            "This is a high-severity indicator. The connection or process "
            "matches patterns often seen with unauthorized remote access or "
            "malware. Investigate immediately."
        ),
        "medium": (
            "This is a medium-severity indicator. The activity is unusual "
            "but may be legitimate. Review the process and remote endpoint."
        ),
        "low": (
            "This is a low-severity indicator. The activity was flagged for "
            "review but is likely benign."
        ),
    }
    base = explanations.get(threat.get("severity", "low"), "")
    return (
        f"{base}\n"
        f"Reason: {threat.get('reason', 'No reason provided')}\n"
        f"Process: {threat.get('process', 'Unknown')} (PID: {threat.get('pid', 'N/A')})\n"
        f"Remote: {threat.get('remote_ip', 'N/A')}:{threat.get('remote_port', 'N/A')}\n"
        f"Local: {threat.get('local_ip', 'N/A')}:{threat.get('local_port', 'N/A')}\n"
        f"Recommended action: Identify the process. If it is not required, "
        f"terminate it and block the remote IP in your firewall."
    )
