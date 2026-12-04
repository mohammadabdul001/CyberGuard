"""Defensive behavior and file-integrity checks for CyberGuard.

All detections are investigation signals, not proof of compromise.
File baselines are created only after an authenticated, explicit user action.
"""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

SUSPICIOUS_WRITABLE_MARKERS = (
    "\\tmp\\", "\\var\\tmp\\", "\\dev\\shm\\",
    "\\appdata\\local\\temp\\", "\\windows\\temp\\", "\\downloads\\",
)
WINDOWS_CORE_PROCESSES = {
    "lsass.exe", "svchost.exe", "services.exe", "winlogon.exe",
    "csrss.exe", "smss.exe", "wininit.exe", "spoolsv.exe",
}
MAX_BASELINE_FILES = 50
MAX_FILE_SIZE = 25 * 1024 * 1024


def _utc_now():
    return datetime.now(timezone.utc).isoformat()


def _alert(title, category, source, severity, description, evidence=None):
    return {
        "title": title,
        "category": category,
        "source": str(source),
        "severity": severity,
        "detected_at": _utc_now(),
        "status": "New",
        "description": description,
        "evidence": evidence or {},
    }


def _public_ip(value):
    import ipaddress
    try:
        ip = ipaddress.ip_address(str(value))
        return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified)
    except ValueError:
        return False


def analyze_process_and_network_behavior(connections, processes):
    """Detect several useful behavior indicators without changing the host."""
    alerts = []
    process_map = {p.get("pid"): p for p in processes if p.get("pid") is not None}

    # A process communicating with many distinct public IPs can indicate
    # scanning, bot activity, or a legitimate browser/updater. Treat as medium.
    destinations = defaultdict(set)
    for conn in connections:
        if str(conn.get("status", "")).upper() != "ESTABLISHED":
            continue
        remote = conn.get("remote") or {}
        ip = remote.get("ip")
        pid = conn.get("pid")
        if pid is not None and _public_ip(ip):
            destinations[pid].add(ip)

    for pid, ips in destinations.items():
        if len(ips) >= 12:
            proc = process_map.get(pid, {})
            name = proc.get("name") or "Unknown"
            alerts.append(_alert(
                "Process connected to many public IP addresses",
                "Behavior",
                f"{name} (PID {pid})",
                "Medium",
                f"This process had established connections to {len(ips)} distinct public IP addresses during this scan. This can be legitimate for browsers, sync clients, or security software; investigate if unexpected.",
                {"pid": pid, "distinct_public_ips": len(ips), "sample_ips": sorted(ips)[:10]},
            ))

    # Writable user/temp locations are a risk signal, not a malware verdict.
    for proc in processes:
        pid = proc.get("pid")
        name = str(proc.get("name") or "Unknown")
        exe = str(proc.get("exe") or proc.get("exe_path") or "")
        normalized = exe.replace("/", "\\").lower()
        if exe and any(marker in normalized for marker in SUSPICIOUS_WRITABLE_MARKERS):
            alerts.append(_alert(
                "Executable launched from a writable location",
                "Process",
                f"{name} (PID {pid})",
                "Medium",
                f"The executable path is {exe}. Malware can run from writable folders, but legitimate installers and user applications may do this too. Verify the file's publisher and expected purpose.",
                {"pid": pid, "executable": exe, "username": proc.get("username") or proc.get("user")},
            ))

        # On Windows, core process names should normally be in the Windows
        # system directory. Flag path mismatch for human verification.
        if os.name == "nt" and name.lower() in WINDOWS_CORE_PROCESSES and exe:
            windows_dir = os.environ.get("WINDIR", r"C:\Windows")
            allowed = (
                os.path.join(windows_dir, "System32").replace("/", "\\").lower(),
                os.path.join(windows_dir, "SysWOW64").replace("/", "\\").lower(),
            )
            parent = os.path.dirname(exe).replace("/", "\\").lower()
            if not any(parent == folder or parent.startswith(folder + "\\") for folder in allowed):
                alerts.append(_alert(
                    "Windows system-process name has an unusual path",
                    "Process Identity",
                    f"{name} (PID {pid})",
                    "High",
                    f"The process uses the name of a Windows core process but its executable path is {exe}. This may be legitimate in unusual environments; verify the file signature and publisher before taking action.",
                    {"pid": pid, "executable": exe},
                ))

    # Deduplicate exact title/source pairs to avoid repeated rows.
    unique = {}
    for item in alerts:
        unique[(item["title"], item["source"])] = item
    return list(unique.values())


def configured_file_paths(value=None):
    raw = value if value is not None else os.getenv("CYBERGUARD_MONITORED_FILES", "")
    paths = []
    for entry in raw.split(";"):
        entry = entry.strip().strip('"')
        if entry:
            paths.append(Path(entry).expanduser())
    return paths[:MAX_BASELINE_FILES]


def _sha256_file(path: Path):
    original = path.expanduser()
    if original.is_symlink():
        raise ValueError("Symbolic links are not supported for file monitoring.")
    resolved = original.resolve(strict=True)
    if not resolved.is_file():
        raise ValueError("Only regular, non-symlink files can be monitored.")
    size = resolved.stat().st_size
    if size > MAX_FILE_SIZE:
        raise ValueError(f"File exceeds the {MAX_FILE_SIZE // (1024 * 1024)} MB monitoring limit.")
    digest = hashlib.sha256()
    with resolved.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return str(resolved), digest.hexdigest(), size


def create_file_baseline(paths: Iterable[Path], baseline_file: Path):
    """Create a baseline explicitly requested by the signed-in user."""
    entries = {}
    errors = []
    for path in list(paths)[:MAX_BASELINE_FILES]:
        try:
            resolved, digest, size = _sha256_file(Path(path))
            entries[resolved] = {"sha256": digest, "size": size}
        except (OSError, ValueError) as exc:
            errors.append({"path": str(path), "error": str(exc)})

    if not entries:
        return {"success": False, "message": "No files could be added to the baseline.", "files": 0, "errors": errors}

    baseline_file = Path(baseline_file)
    baseline_file.parent.mkdir(parents=True, exist_ok=True)
    payload = {"created_at": _utc_now(), "algorithm": "SHA-256", "files": entries}
    baseline_file.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix="cyberguard-baseline-", dir=str(baseline_file.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, baseline_file)
    finally:
        if os.path.exists(temp_name):
            os.unlink(temp_name)

    return {"success": True, "created_at": payload["created_at"], "files": len(entries), "errors": errors}


def check_file_integrity(paths: Iterable[Path], baseline_file: Path):
    configured = list(paths)[:MAX_BASELINE_FILES]
    if not configured:
        return {"status": "not_configured", "monitored": 0, "modified": [], "missing": [], "errors": []}

    baseline_file = Path(baseline_file)
    if not baseline_file.exists():
        return {"status": "baseline_required", "monitored": 0, "modified": [], "missing": [], "errors": []}

    try:
        baseline = json.loads(baseline_file.read_text(encoding="utf-8"))
        expected = baseline.get("files", {})
    except (OSError, ValueError, AttributeError):
        return {"status": "error", "monitored": 0, "modified": [], "missing": [], "errors": [{"error": "Baseline file is unreadable or invalid."}]}

    modified, missing, errors = [], [], []
    for path in configured:
        try:
            resolved, digest, size = _sha256_file(Path(path))
            previous = expected.get(resolved)
            if previous is None:
                modified.append({"path": resolved, "reason": "not_in_baseline", "sha256": digest, "size": size})
            elif previous.get("sha256") != digest or previous.get("size") != size:
                modified.append({"path": resolved, "reason": "content_changed", "sha256": digest, "size": size})
        except FileNotFoundError:
            missing.append({"path": str(path), "reason": "file_missing"})
        except (OSError, ValueError) as exc:
            errors.append({"path": str(path), "error": str(exc)})

    status = "changed" if modified or missing else "clean"
    return {
        "status": status,
        "baseline_created_at": baseline.get("created_at"),
        "monitored": len(configured),
        "modified": modified,
        "missing": missing,
        "errors": errors,
    }


def behavior_alerts_from_integrity(result):
    alerts = []
    for item in result.get("modified", []):
        alerts.append(_alert(
            "Monitored file changed",
            "File Integrity",
            item.get("path", "Unknown file"),
            "High",
            "A monitored file differs from its approved SHA-256 baseline. Confirm whether this change was authorized before restoring or replacing the file.",
            item,
        ))
    for item in result.get("missing", []):
        alerts.append(_alert(
            "Monitored file is missing",
            "File Integrity",
            item.get("path", "Unknown file"),
            "High",
            "A monitored file is missing. Confirm whether it was intentionally moved or removed.",
            item,
        ))
    return alerts
