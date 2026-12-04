
import os
import sys
import json
import time
import socket
import platform
import subprocess
import ipaddress
from pathlib import Path
from datetime import datetime, timezone
from functools import wraps
from urllib.parse import quote_plus
from collections import defaultdict
from datetime import datetime, timedelta


import psutil
import requests

from advanced_detection import (
    analyze_process_and_network_behavior,
    configured_file_paths,
    create_file_baseline,
    check_file_integrity,
    behavior_alerts_from_integrity,
)

from flask import (
    Flask, render_template, request, redirect, url_for,
    flash, jsonify, session, send_file
)
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect
from flask_bcrypt import Bcrypt
from dotenv import load_dotenv

# ---------------------------------------------------------
# 1. CONFIGURATION
# ---------------------------------------------------------



BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

app = Flask(__name__)

app.config["SECRET_KEY"] = os.getenv("SECRET_KEY")

if not app.config["SECRET_KEY"]:
    raise RuntimeError(
        "SECRET_KEY is missing. Add a stable SECRET_KEY to your .env file."
    )

DB_USER = quote_plus(os.getenv("DB_USER", "root"))
DB_PASSWORD_RAW = os.getenv("DB_PASSWORD", "").strip()
if not DB_PASSWORD_RAW:
    raise RuntimeError("DB_PASSWORD is missing. Add it to your local .env file.")
DB_PASSWORD = quote_plus(DB_PASSWORD_RAW)
DB_HOST = os.getenv("DB_HOST", "localhost")
DB_PORT = os.getenv("DB_PORT", "3306")
DB_NAME = os.getenv("DB_NAME", "cybersecurity_monitor")

app.config["SQLALCHEMY_DATABASE_URI"] = (
    f"mysql+pymysql://{DB_USER}:{DB_PASSWORD}"
    f"@{DB_HOST}:{DB_PORT}/{DB_NAME}"
)

app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = (
    os.getenv("COOKIE_SECURE", "False").lower() == "true"
)
app.config["PERMANENT_SESSION_LIFETIME"] = 3600

db = SQLAlchemy(app)
bcrypt = Bcrypt(app)
csrf = CSRFProtect(app)


# ---------------------------------------------------------
# 2. DATABASE MODELS
# All models are now inside app.py
# ---------------------------------------------------------

class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    created_at = db.Column(
        db.DateTime, default=lambda: datetime.now(timezone.utc)
    )


class LoginHistory(db.Model):
    __tablename__ = "login_history"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    username = db.Column(db.String(50))
    ip_address = db.Column(db.String(45))
    status = db.Column(db.String(20), nullable=False)
    login_time = db.Column(
        db.DateTime, default=lambda: datetime.now(timezone.utc)
    )


class SecurityReport(db.Model):
    __tablename__ = "security_reports"

    id = db.Column(db.Integer, primary_key=True)
    report_data = db.Column(db.Text, nullable=False)
    created_at = db.Column(
        db.DateTime, default=lambda: datetime.now(timezone.utc)
    )


class Incident(db.Model):
    __tablename__ = "incidents"

    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text)
    severity = db.Column(db.String(30), default="Medium")
    status = db.Column(db.String(30), default="Open")
    created_at = db.Column(
        db.DateTime, default=lambda: datetime.now(timezone.utc)
    )


# ---------------------------------------------------------
# 3. AUTHENTICATION
# ---------------------------------------------------------

def login_required(function):
    @wraps(function)
    def decorated_function(*args, **kwargs):
        if "user_id" not in session:
            if request.path.startswith("/api/"):
                return jsonify({"error": "Authentication required"}), 401
            return redirect(url_for("login"))
        return function(*args, **kwargs)
    return decorated_function


def record_login(username, status, user_id=None):
    try:
        entry = LoginHistory(
            username=username,
            user_id=user_id,
            ip_address=request.remote_addr,
            status=status
        )
        db.session.add(entry)
        db.session.commit()
    except Exception:
        db.session.rollback()
        app.logger.exception("Could not record login history")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not username or not email or not password:
            flash("Please complete all required fields.", "error")
            return redirect(url_for("register"))

        if password != confirm_password:
            flash("Passwords do not match.", "error")
            return redirect(url_for("register"))

        if len(password) < 10:
            flash("Password must be at least 10 characters.", "error")
            return redirect(url_for("register"))

        existing_user = User.query.filter(
            db.or_(User.username == username, User.email == email)
        ).first()

        if existing_user:
            flash("Username or email already exists.", "error")
            return redirect(url_for("register"))

        hashed_password = bcrypt.generate_password_hash(
            password
        ).decode("utf-8")

        user = User(
            username=username,
            email=email,
            password_hash=hashed_password
        )

        try:
            db.session.add(user)
            db.session.commit()
            flash("Registration successful. Please log in.", "success")
            return redirect(url_for("login"))
        except Exception:
            db.session.rollback()
            app.logger.exception("Registration failed")
            flash("Registration failed. Please try again.", "error")

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = User.query.filter(
            db.or_(User.username == username, User.email == username.lower())
        ).first()

        if user and bcrypt.check_password_hash(
            user.password_hash, password
        ):
            session.clear()
            session.permanent = True
            session["user_id"] = user.id
            session["username"] = user.username

            record_login(user.username, "Success", user.id)
            return redirect(url_for("dashboard"))

        record_login(username, "Failed")
        flash("Invalid username or password.", "error")
        pass

    return render_template("login.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("login"))


# ---------------------------------------------------------
# 4. FIREWALL MONITOR
# Read-only checks. This code does not change firewall rules.
# ---------------------------------------------------------

def run_command(command, timeout=60):
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False
        )

        return result.stdout, result.stderr

    except subprocess.TimeoutExpired:
        return "", f"Command timed out after {timeout} seconds."

    except Exception as e:
        app.logger.exception("Command execution failed")
        return "", str(e)


def check_firewall():
    if platform.system().lower() != "windows":
        return {
            "available": False,
            "status": "unknown",
            "error": "This firewall checker currently supports Windows only.",
            "os": platform.system(),
            "profiles": [],
            "rules": [],
            "listening_ports": [],
            "rule_count": 0
        }

    try:
        # Get Windows Firewall profiles.
        profile_command = (
            "Get-NetFirewallProfile | "
            "Select-Object Name, Enabled, DefaultInboundAction, "
            "DefaultOutboundAction | ConvertTo-Json -Compress"
        )

        output, error = run_command([
            "powershell",
            "-NoProfile",
            "-Command",
            profile_command
        ])

        if not output.strip():
            return {
                "available": False,
                "status": "unknown",
                "error": error or "Could not retrieve firewall profiles.",
                "os": "Windows 11",
                "profiles": [],
                "rules": [],
                "listening_ports": [],
                "rule_count": 0
            }

        raw_profiles = json.loads(output.strip())

        if isinstance(raw_profiles, dict):
            raw_profiles = [raw_profiles]

        profiles = []

        for profile in raw_profiles:
            enabled = str(profile.get("Enabled", "")).lower() in (
                "true", "1"
            )

            profiles.append({
                "name": profile.get("Name", "Unknown"),
                "enabled": enabled,
                "status": "Enabled" if enabled else "Disabled",
                "inbound": profile.get(
                    "DefaultInboundAction", "Unknown"
                ),
                "outbound": profile.get(
                    "DefaultOutboundAction", "Unknown"
                )
            })

        enabled_count = sum(
            1 for profile in profiles if profile["enabled"]
        )

        if profiles and enabled_count == len(profiles):
            status = "enabled"
        elif enabled_count == 0:
            status = "disabled"
        else:
            status = "partial"

        
        # Retrieve enabled firewall rules and their actual protocols.
        rule_command = r"""
        $rules = Get-NetFirewallRule -PolicyStore ActiveStore -Enabled True |
                 Select-Object -First 100

        $result = foreach ($rule in $rules) {
            $filters = @($rule | Get-NetFirewallPortFilter)

            $protocols = foreach ($filter in $filters) {
                switch ([string]$filter.Protocol) {
                    "6"   { "TCP" }
                    "17"  { "UDP" }
                    "1"   { "ICMPv4" }
                    "58"  { "ICMPv6" }
                    "256" { "Any" }
                    default {
                        if ($filter.Protocol) {
                            [string]$filter.Protocol
                        } else {
                            "Any"
                        }
                    }
                }
            }

            [PSCustomObject]@{
                Name      = $rule.DisplayName
                Direction = [string]$rule.Direction
                Action    = [string]$rule.Action
                Protocol  = (@($protocols | Select-Object -Unique) -join ", ")
                Status    = "Enabled"
            }
        }

        ConvertTo-Json -InputObject @($result) -Compress
        """

        rule_output, rule_error = run_command([
            "powershell",
            "-NoProfile",
            "-Command",
            rule_command
        ])

        rules = []

        if rule_output.strip():
            raw_rules = json.loads(rule_output.strip())

            if isinstance(raw_rules, dict):
                raw_rules = [raw_rules]

            for rule in raw_rules:
                rules.append({
                    "name": rule.get("Name", "Unknown"),
                    "direction": rule.get("Direction", "Unknown"),
                    "action": rule.get("Action", "Unknown"),
                    "protocol": rule.get("Protocol", "Any"),
                    "status": rule.get("Status", "Enabled")
                })


        # Retrieve listening TCP and UDP ports.
        port_command = (
            "Get-NetTCPConnection -State Listen "
            "| Select-Object -ExpandProperty LocalPort; "
            "Get-NetUDPEndpoint "
            "| Select-Object -ExpandProperty LocalPort "
            "| Sort-Object -Unique"
        )

        port_output, port_error = run_command([
            "powershell",
            "-NoProfile",
            "-Command",
            port_command
        ])

        listening_ports = []

        if port_output.strip():
            listening_ports = sorted({
                int(line.strip())
                for line in port_output.splitlines()
                if line.strip().isdigit()
            })

        return {
            "available": True,
            "status": status,
            "os": "Windows 11",
            "profiles": profiles,
            "rules": rules,
            "rule_count": len(rules),
            "listening_ports": listening_ports,
            "error": None
        }

    except Exception as e:
        app.logger.exception("Windows firewall check failed")

        return {
            "available": False,
            "status": "unknown",
            "error": str(e),
            "os": "Windows 11",
            "profiles": [],
            "rules": [],
            "listening_ports": [],
            "rule_count": 0
        }

# ---------------------------------------------------------
# 5. NETWORK MONITOR
# ---------------------------------------------------------

def scan_network_connections():
    connections = []
    errors = []

    try:
        for connection in psutil.net_connections(kind="inet"):
            local_ip = ""
            local_port = 0
            remote_ip = ""
            remote_port = 0

            if connection.laddr:
                local_ip = connection.laddr.ip
                local_port = connection.laddr.port

            if connection.raddr:
                remote_ip = connection.raddr.ip
                remote_port = connection.raddr.port

            try:
                process_name = (
                    psutil.Process(connection.pid).name()
                    if connection.pid
                    else "Unknown"
                )
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                process_name = "Unknown"

            connections.append({
                "category": (
                    "TCP"
                    if connection.type == socket.SOCK_STREAM
                    else "UDP"
                ),
                "local": {
                    "ip": local_ip,
                    "port": local_port
                },
                "remote": {
                    "ip": remote_ip,
                    "port": remote_port
                },
                "status": connection.status or "UNKNOWN",
                "pid": connection.pid,
                "process": process_name
            })

    except psutil.AccessDenied:
        errors.append(
            "Access denied while reading network connections. "
            "Try running the application with appropriate permissions."
        )
    except Exception as e:
        app.logger.exception("Network connection scan failed")
        errors.append(str(e))

    return connections, errors



def get_network_interfaces():
    interfaces = []

    try:
        addresses = psutil.net_if_addrs()
        stats = psutil.net_if_stats()

        for name, address_list in addresses.items():
            interface_stats = stats.get(name)

            ipv4 = [
                addr.address
                for addr in address_list
                if addr.family == socket.AF_INET
            ]

            interfaces.append({
                "name": name,
                "ip": ", ".join(ipv4) if ipv4 else "--",
                "status": (
                    "Up" if interface_stats and interface_stats.isup
                    else "Down"
                ),
                "speed": (
                    interface_stats.speed if interface_stats else 0
                )
            })

    except Exception:
        app.logger.exception("Could not retrieve network interfaces")

    return interfaces



# ---------------------------------------------------------
# 6. PROCESS MONITOR
# ---------------------------------------------------------

def get_processes():
    processes = []
    errors = []

    for process in psutil.process_iter(
        ["pid", "name", "username", "cpu_percent", "memory_percent", "status", "exe"]
    ):
        try:
            processes.append(process.info)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    processes.sort(
        key=lambda item: item.get("memory_percent") or 0,
        reverse=True
    )

    return processes[:200], errors


# ---------------------------------------------------------
# 7. THREAT DETECTION
# These are review indicators, not proof of an attack.
# ---------------------------------------------------------
def detect_threats(connections, firewall):
    """
    Generate investigation alerts from network, process, firewall,
    and failed-login indicators.
    """
    alerts = []
    detected_at = datetime.now(timezone.utc).isoformat()

    def add_alert(title, category, source, severity, description):
        alerts.append({
            "title": title,
            "category": category,
            "source": str(source),
            "severity": severity,
            "detected_at": detected_at,
            "status": "New",
            "description": description
        })

    # 1. Firewall checks
    firewall_status = str(firewall.get("status", "unknown")).lower()

    if firewall_status in ("disabled", "inactive", "off"):
        add_alert(
            "Firewall is disabled",
            "Firewall",
            "System firewall",
            "High",
            "The system firewall appears to be disabled or inactive. "
            "Check the operating system firewall settings."
        )

    # 2. Network checks
    listening = [
        item for item in connections
        if str(item.get("status", "")).upper() == "LISTEN"
    ]

    if len(listening) > 20:
        add_alert(
            "Large number of listening ports",
            "Network",
            f"{len(listening)} listening sockets",
            "Medium",
            f"The scan found {len(listening)} listening network sockets. "
            "Review the services and ports to confirm they are expected."
        )

    for item in listening:
        local_info = item.get("local") or {}
        local_ip = str(local_info.get("ip", ""))
        local_port = local_info.get("port", "unknown")

        if local_ip in ("0.0.0.0", "::", "::0"):
            add_alert(
                "Service listening on all interfaces",
                "Network",
                f"{local_ip}:{local_port}",
                "Low",
                f"Process {item.get('process', 'Unknown')} "
                f"(PID {item.get('pid', 'unknown')}) is listening on "
                "all network interfaces. Confirm that this exposure is intended."
            )

    # 3. Suspicious process location checks
    # A process running from one of these folders is a review indicator,
    # not proof that the process is malicious.
    suspicious_folder_markers = (
        "\\appdata\\local\\temp\\",
        "\\windows\\temp\\",
        "\\downloads\\",
        "/tmp/",
        "/var/tmp/",
        "/dev/shm/"
    )

    try:
        for proc in psutil.process_iter(
            ["pid", "name", "username", "exe", "cmdline"]
        ):
            try:
                info = proc.info
                exe_path = str(info.get("exe") or "")
                normalized_path = exe_path.replace("/", "\\").lower()

                if exe_path and any(
                    marker in normalized_path
                    for marker in suspicious_folder_markers
                ):
                    add_alert(
                        "Process running from a temporary or user folder",
                        "Process",
                        f"{info.get('name', 'Unknown')} (PID {info.get('pid')})",
                        "Medium",
                        "Executable path: "
                        f"{exe_path}. Username: "
                        f"{info.get('username') or 'Unknown'}. "
                        "Verify that this program was intentionally installed "
                        "or launched from this location."
                    )

            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

    except Exception:
        app.logger.exception("Process threat inspection failed")

    # 4. Failed login checks: 5 or more failures from one IP or
    # for one username during the previous 15 minutes.
    try:
        cutoff = datetime.now() - timedelta(minutes=15)

        failed_logins = LoginHistory.query.filter(
            LoginHistory.status == "Failed",
            LoginHistory.login_time >= cutoff
        ).all()

        failures_by_ip = defaultdict(int)
        failures_by_username = defaultdict(int)

        for login in failed_logins:
            if login.ip_address:
                failures_by_ip[login.ip_address] += 1

            if login.username:
                failures_by_username[login.username] += 1

        for ip_address, count in failures_by_ip.items():
            if count >= 5:
                add_alert(
                    "Repeated failed login attempts",
                    "Login",
                    ip_address,
                    "High",
                    f"{count} failed login attempts were recorded from "
                    f"IP address {ip_address} in the last 15 minutes."
                )

        for username, count in failures_by_username.items():
            if count >= 5:
                add_alert(
                    "Repeated failed logins for one account",
                    "Login",
                    username,
                    "High",
                    f"{count} failed login attempts were recorded for "
                    f"username {username} in the last 15 minutes."
                )

    except Exception:
        app.logger.exception("Failed-login threat inspection failed")

    # Put the most serious alerts first.
    severity_order = {
        "Critical": 0,
        "High": 1,
        "Medium": 2,
        "Low": 3
    }
    alerts.sort(key=lambda alert: severity_order.get(alert["severity"], 4))

    return alerts[:100]

# ---------------------------------------------------------
# 8. VULNERABILITY SCANNER
# Requires pip-audit to be installed.
# ---------------------------------------------------------


def scan_dependencies(tool="pip-audit"):
    try:
        if tool != "pip-audit":
            return {
                "status": "Error",
                "message": "Only pip-audit is implemented in this scanner function.",
                "vulnerabilities": []
            }

        output, error = run_command(
            [
                sys.executable,
                "-m",
                "pip_audit",
                "--format",
                "json"
            ],
            timeout=180
        )

        if not output:
            app.logger.error("pip-audit produced no output: %s", error)

            return {
                "status": "Error",
                "message": error or "pip-audit returned no output.",
                "vulnerabilities": []
            }

        results = json.loads(output)

        # pip-audit JSON output should contain a list of dependency objects.
        if isinstance(results, dict):
            dependencies = results.get("dependencies", [])
        elif isinstance(results, list):
            dependencies = results
        else:
            raise ValueError("Unexpected pip-audit JSON format.")

        vulnerabilities = []

        for dependency in dependencies:

            # Ignore malformed entries instead of crashing.
            if not isinstance(dependency, dict):
                app.logger.warning(
                    "Skipping unexpected dependency entry: %s",
                    type(dependency).__name__
                )
                continue

            package_name = dependency.get("name", "Unknown")
            package_version = dependency.get("version", "Unknown")

            dependency_vulns = dependency.get("vulns", [])

            if not isinstance(dependency_vulns, list):
                continue

            for vulnerability in dependency_vulns:

                if not isinstance(vulnerability, dict):
                    continue

                vulnerabilities.append({
                    "package": package_name,
                    "version": package_version,
                    "installed_version": package_version,
                    "id": vulnerability.get("id", "Unknown"),
                    "advisory": vulnerability.get("id", "Unknown"),
                    "description": vulnerability.get("description", ""),
                    "severity": "Unknown",
                    "fixed_version": ", ".join(
                        vulnerability.get("fix_versions", [])
                    ) if isinstance(
                        vulnerability.get("fix_versions", []), list
                    ) else ""
                })

        return {
            "status": "Completed",
            "vulnerabilities": vulnerabilities,
            "count": len(vulnerabilities)
        }

    except json.JSONDecodeError:
        app.logger.exception("Could not parse pip-audit JSON output")

        return {
            "status": "Error",
            "message": "pip-audit returned invalid JSON.",
            "vulnerabilities": []
        }

    except Exception as e:
        app.logger.exception("Vulnerability scan failed")

        return {
            "status": "Error",
            "message": str(e),
            "vulnerabilities": []
        }

def save_vulnerability_results(scan_result):
    """Save a vulnerability scan using the existing SecurityReport table."""
    report = SecurityReport(
        report_data=json.dumps({
            "type": "vulnerability_scan",
            "scan": scan_result
        })
    )
    db.session.add(report)
    db.session.commit()
    return report.id

@app.route("/api/vulnerabilities", methods=["POST"])
@login_required
def api_vulnerabilities():
    try:
        data = request.get_json(silent=True) or {}
        tool = data.get("tool", "pip-audit")

        if tool not in ("pip-audit", "bandit"):
            return jsonify({
                "success": False,
                "error": "Invalid scanner selected."
            }), 400

        result = scan_dependencies(tool)

        if result.get("status") != "Completed":
            app.logger.error(
                "Vulnerability scan did not complete: %s",
                result.get("message", "No error details returned")
            )
            return jsonify({
                "success": False,
                "error": result.get("message", "Vulnerability scan failed.")
            }), 500

        return jsonify({
            "success": True,
            **result
        }), 200

    except Exception:
        app.logger.exception("Vulnerability API route failed")
        return jsonify({
            "success": False,
            "error": "The vulnerability scan could not be completed."
        }), 500
    
@app.route("/api/vulnerability-results", methods=["GET"])
@login_required
def api_vulnerability_results():
    try:
        reports = (
            SecurityReport.query
            .order_by(SecurityReport.created_at.desc())
            .limit(50)
            .all()
        )

        for report in reports:
            try:
                saved = json.loads(report.report_data or "{}")
            except (TypeError, json.JSONDecodeError):
                continue

            if saved.get("type") == "vulnerability_scan":
                scan = saved.get("scan", {})

                return jsonify({
                    "success": True,
                    "results": scan.get("vulnerabilities", []),
                    "status": scan.get("status", "Completed"),
                    "tool": scan.get("tool"),
                    "count": scan.get("count", 0)
                }), 200

        return jsonify({
            "success": True,
            "results": [],
            "status": "No scans yet",
            "count": 0
        }), 200

    except Exception:
        app.logger.exception("Could not load vulnerability results")

        return jsonify({
            "success": False,
            "error": "Could not load vulnerability results.",
            "results": []
        }), 500


# ---------------------------------------------------------
# 9. IP REPUTATION CHECK
# Requires a VirusTotal API key in .env.
# ---------------------------------------------------------


def check_ip_reputation(ip_address):
    import ipaddress
    import os
    import requests

    try:
        parsed_ip = ipaddress.ip_address(ip_address.strip())
    except (ValueError, AttributeError):
        return {
            "status": "Error",
            "message": "Invalid IP address."
        }

    if not parsed_ip.is_global:
        return {
            "status": "Not checked",
            "ip": str(parsed_ip),
            "reputation": "unknown",
            "score": 0,
            "source": "VirusTotal",
            "message": "Private or non-public IP addresses are not submitted."
        }

    api_key = os.getenv("VIRUSTOTAL_API_KEY")

    if not api_key:
        return {
            "status": "Not configured",
            "ip": str(parsed_ip),
            "reputation": "unknown",
            "score": 0,
            "source": "VirusTotal",
            "message": "Add VIRUSTOTAL_API_KEY to your .env file."
        }

    try:
        response = requests.get(
            f"https://www.virustotal.com/api/v3/ip_addresses/{parsed_ip}",
            headers={"x-apikey": api_key},
            timeout=20
        )

        if response.status_code == 404:
            return {
                "status": "Completed",
                "ip": str(parsed_ip),
                "reputation": "unknown",
                "score": 0,
                "source": "VirusTotal",
                "message": "No reputation record found.",
                "analysis": {}
            }

        response.raise_for_status()

        data = response.json()["data"]["attributes"]
        stats = data.get("last_analysis_stats", {})

        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        harmless = int(stats.get("harmless", 0))
        undetected = int(stats.get("undetected", 0))

        if malicious > 0:
            reputation = "malicious"
        elif suspicious > 0:
            reputation = "suspicious"
        else:
            reputation = "clean"

        return {
            "status": "Completed",
            "ip": str(parsed_ip),
            "reputation": reputation,
            "score": malicious + suspicious,
            "source": "VirusTotal",
            "analysis": {
                "malicious": malicious,
                "suspicious": suspicious,
                "harmless": harmless,
                "undetected": undetected
            },
            "details": data.get("reputation", 0)
        }

    except requests.exceptions.HTTPError as error:
        status_code = error.response.status_code if error.response else None

        if status_code == 401:
            message = "VirusTotal API key is invalid."
        elif status_code == 403:
            message = "VirusTotal API access is forbidden."
        elif status_code == 429:
            message = "VirusTotal API rate limit reached. Try again later."
        else:
            message = f"VirusTotal request failed: {error}"

        return {"status": "Error", "message": message}

    except requests.RequestException as error:
        return {
            "status": "Error",
            "message": f"Network error: {error}"
        }

    except (KeyError, TypeError, ValueError):
        return {
            "status": "Error",
            "message": "Unexpected response from VirusTotal."
        }


# ---------------------------------------------------------
# 10. INCIDENT MANAGEMENT
# ---------------------------------------------------------

def create_incident(title, description, severity="Medium"):
    incident = Incident(
        title=title,
        description=description,
        severity=severity,
        status="Open"
    )

    db.session.add(incident)
    db.session.commit()

    return incident


# ---------------------------------------------------------
# 11. SECURITY SCAN AND REPORT STORAGE
# ---------------------------------------------------------

def run_security_scan():
    firewall = check_firewall()
    connections, network_errors = scan_network_connections()
    processes, process_errors = get_processes()

    listening = [
        item for item in connections
        if item["status"] == "LISTEN"
    ]

    established = [
        item for item in connections
        if item["status"] == "ESTABLISHED"
    ]

    alerts = detect_threats(connections, firewall)

    # Additional endpoint-behavior signals that complement the firewall.
    behavior_alerts = analyze_process_and_network_behavior(
        connections, processes
    )
    file_integrity = check_file_integrity(
        configured_file_paths(),
        Path(app.instance_path) / "cyberguard_file_baseline.json"
    )
    integrity_alerts = behavior_alerts_from_integrity(file_integrity)
    alerts.extend(behavior_alerts)
    alerts.extend(integrity_alerts)

    report = {
        "scan_time": datetime.now(timezone.utc).isoformat(),
        "system": {
            "hostname": socket.gethostname(),
            "operating_system": platform.platform(),
            "cpu_percent": psutil.cpu_percent(interval=0.5),
            "memory_percent": psutil.virtual_memory().percent,
            "disk_percent": psutil.disk_usage(os.path.abspath(os.sep)).percent
        },
        "firewall": firewall,
        "network": {
            "total_connections": len(connections),
            "listening": len(listening),
            "established": len(established),
            "connections": connections,
            "errors": network_errors
        },
        "processes": {
            "total": len(processes),
            "items": processes[:50],
            "errors": process_errors
        },
        "alerts": alerts,
        "behavior_analysis": {
            "process_network_alerts": behavior_alerts,
            "file_integrity": file_integrity
        }
    }

    return report


def save_report(report):
    record = SecurityReport(report_data=json.dumps(report, default=str))
    db.session.add(record)
    db.session.commit()
    return record.id


# ---------------------------------------------------------
# 12. PDF REPORT GENERATOR
# Requires reportlab.
# ---------------------------------------------------------

def generate_pdf_report(report, output_path):
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas

    pdf = canvas.Canvas(output_path, pagesize=A4)
    width, height = A4
    y = height - 50

    def write_line(text):
        nonlocal y

        if y < 60:
            pdf.showPage()
            y = height - 50

        pdf.drawString(40, y, str(text)[:110])
        y -= 18

    pdf.setTitle("Cybersecurity Monitor Report")
    write_line("CYBERSECURITY MONITOR REPORT")
    write_line(f"Scan time: {report.get('scan_time', 'Unknown')}")
    write_line("")
    write_line("SYSTEM INFORMATION")

    system = report.get("system", {})
    write_line(f"Hostname: {system.get('hostname')}")
    write_line(f"Operating system: {system.get('operating_system')}")
    write_line(f"CPU usage: {system.get('cpu_percent')}%")
    write_line(f"Memory usage: {system.get('memory_percent')}%")
    write_line(f"Disk usage: {system.get('disk_percent')}%")

    write_line("")
    write_line("FIREWALL")
    firewall = report.get("firewall", {})
    write_line(f"Status: {firewall.get('status')}")

    network = report.get("network", {})
    write_line("")
    write_line("NETWORK")
    write_line(f"Total connections: {network.get('total_connections')}")
    write_line(f"Listening sockets: {network.get('listening')}")
    write_line(f"Established sockets: {network.get('established')}")

    write_line("")
    write_line("ALERTS")

    for alert in report.get("alerts", []):
        write_line(
            f"[{alert.get('severity')}] {alert.get('title')}"
        )
        write_line(alert.get("description", ""))

    pdf.save()


# ---------------------------------------------------------
# 13. AI SECURITY ASSISTANT

def ask_ai_assistant(question, security_context):
    import requests

    system_prompt = (
        "You are CyberGuard, a defensive cybersecurity assistant. "
        "Explain security alerts and recommend safe, authorized "
        "defensive steps. Do not provide instructions for unauthorized "
        "access, malware, credential theft, or evasion. Never claim that "
        "an alert proves an attack. Do not execute commands or make "
        "changes to the user's computer. Clearly distinguish confirmed "
        "facts from possible risks."
    )

    user_prompt = (
        f"Security information:\n"
        f"{json.dumps(security_context, default=str)}\n\n"
        f"Question:\n{question}"
    )

    use_ollama = os.getenv(
        "USE_OLLAMA", "true"
    ).lower() == "true"

    try:
        # OPTION 1: LOCAL OLLAMA
        if use_ollama:

            base_url = os.getenv(
                "OLLAMA_BASE_URL",
                "http://127.0.0.1:11434"
            ).rstrip("/")

            model = os.getenv("OLLAMA_MODEL", "llama3")

            response = requests.post(
                f"{base_url}/api/chat",
                json={
                    "model": model,
                    "messages": [
                        {
                            "role": "system",
                            "content": system_prompt
                        },
                        {
                            "role": "user",
                            "content": user_prompt
                        }
                    ],
                    "stream": False
                },
                timeout=180
            )

            response.raise_for_status()

            result = response.json()

            answer = result.get(
                "message", {}
            ).get("content", "").strip()

            if not answer:
                raise ValueError(
                    "Ollama returned an empty response."
                )

            return {
                "status": "Completed",
                "provider": "Ollama",
                "answer": answer
            }

        # OPTION 2: OPENAI
        else:

            api_key = os.getenv(
                "OPENAI_API_KEY", ""
            ).strip()

            if not api_key:
                return {
                    "status": "Not configured",
                    "provider": "OpenAI",
                    "answer": "OpenAI API key is missing. Add OPENAI_API_KEY to your .env file."
                }

            from openai import OpenAI

            client = OpenAI(api_key=api_key)

            response = client.chat.completions.create(
                model=os.getenv(
                    "OPENAI_MODEL", "gpt-4.1-mini"
                ),
                messages=[
                    {
                        "role": "system",
                        "content": system_prompt
                    },
                    {
                        "role": "user",
                        "content": user_prompt
                    }
                ],
                temperature=0.3
            )

            answer = response.choices[0].message.content

            return {
                "status": "Completed",
                "provider": "OpenAI",
                "answer": answer or "The AI returned an empty response."
            }

    except requests.exceptions.ConnectionError:
        app.logger.exception("Ollama connection failed")

        return {
            "status": "Error",
            "provider": "Ollama",
            "answer": "Cannot connect to Ollama. Make sure Ollama is running at the configured address."
        }

    except requests.exceptions.Timeout:
        app.logger.exception("AI request timed out")

        return {
            "status": "Error",
            "answer": "The AI request timed out. Try again or use a smaller model."
        }

    except Exception:
        app.logger.exception("AI assistant request failed")

        return {
            "status": "Error",
            "answer": "AI assistant request failed. Check provider settings and application logs."
        }


# ---------------------------------------------------------
# 14. MAIN PAGES
# ---------------------------------------------------------

@app.route("/")
@login_required
def dashboard():
    return render_template("dashboard.html")


@app.route("/threats")
@login_required
def threats():
    return render_template("threats.html")


@app.route("/network")
@login_required
def network():
    return render_template("network.html")


@app.route("/alerts")
@login_required
def alerts():
    return render_template("alerts.html")


@app.route("/processes")
@login_required
def processes():
    return render_template("processes.html")


@app.route("/vulnerabilities")
@login_required
def vulnerabilities():
    return render_template("vulnerabilities.html")


@app.route("/firewall")
@login_required
def firewall():
    return render_template("firewall.html")


@app.route("/ip-reputation")
@login_required
def ip_reputation():
    return render_template("ip_reputation.html")


@app.route("/login-activity")
@login_required
def login_activity():
    history = LoginHistory.query.order_by(
        LoginHistory.login_time.desc()
    ).limit(200).all()

    return render_template("login_activity.html", history=history)


@app.route("/incidents")
@login_required
def incidents():
    all_incidents = Incident.query.order_by(
        Incident.created_at.desc()
    ).all()

    return render_template(
        "incidents.html",
        incidents=all_incidents
    )


@app.route("/reports")
@login_required
def reports():
    all_reports = SecurityReport.query.order_by(
        SecurityReport.created_at.desc()
    ).all()

    return render_template("reports.html", reports=all_reports)


@app.route("/ai-assistant")
@login_required
def ai_assistant():
    return render_template("ai_assistant.html")


@app.route("/settings")
@login_required
def settings():
    return render_template("settings.html")


# ---------------------------------------------------------
# 15. API ROUTES
# ---------------------------------------------------------

@app.route("/api/health")
@login_required
def api_health():
    try:
        db.session.execute(db.text("SELECT 1"))
        database_status = "Connected"
    except Exception:
        database_status = "Disconnected"

    return jsonify({
        "status": "OK",
        "database": database_status
    })

@app.route("/api/dashboard-stats")
@login_required
def api_dashboard_stats():
    try:
        cpu_usage = psutil.cpu_percent(interval=0.2)
        memory_usage = psutil.virtual_memory().percent
        disk_usage = psutil.disk_usage(os.path.abspath(os.sep)).percent

        process_list, process_errors = get_processes()

        try:
            network_connections, network_errors = scan_network_connections()
        except Exception:
            app.logger.exception("Dashboard network statistics failed")
            network_connections = []
            network_errors = ["Network scan failed"]

        established_connections = sum(
            1 for item in network_connections
            if str(item.get("status", "")).upper() == "ESTABLISHED"
        )

        listening_connections = sum(
            1 for item in network_connections
            if str(item.get("status", "")).upper() == "LISTEN"
        )

        latest_report = SecurityReport.query.order_by(
            SecurityReport.created_at.desc()
        ).first()

        latest_alerts = []
        if latest_report and latest_report.report_data:
            try:
                report_data = json.loads(latest_report.report_data)
                latest_alerts = report_data.get("alerts", [])
            except (ValueError, TypeError):
                app.logger.warning("Could not parse latest security report")

        return jsonify({
            "success": True,
            "cpu_usage": cpu_usage,
            "memory_usage": memory_usage,
            "disk_usage": disk_usage,
            "total_processes": len(process_list),
            "active_connections": established_connections,
            "listening_connections": listening_connections,
            "total_alerts": len(latest_alerts),
            "critical_alerts": sum(
                1 for alert in latest_alerts
                if alert.get("severity") == "Critical"
            ),
            "high_alerts": sum(
                1 for alert in latest_alerts
                if alert.get("severity") == "High"
            ),
            "process_errors": process_errors,
            "network_errors": network_errors
        })

    except Exception:
        app.logger.exception("Dashboard statistics failed")
        return jsonify({
            "success": False,
            "error": "Unable to retrieve dashboard statistics."
        }), 500

@app.route("/api/scan", methods=["POST"])
@login_required
def api_scan():
    try:
        report = run_security_scan()
        report_id = save_report(report)

        return jsonify({
            "success": True,
            "report_id": report_id,
            "report": report
        })

    except Exception:
        db.session.rollback()
        app.logger.exception("Security scan failed")
        return jsonify({
            "success": False,
            "error": "Security scan failed. Check application logs."
        }), 500





@app.route("/api/network")
@login_required
def api_network():
    try:
        counters = psutil.net_io_counters()
        connections, errors = scan_network_connections()
        interfaces = get_network_interfaces()

        return jsonify({
            "bytes_recv": counters.bytes_recv,
            "bytes_sent": counters.bytes_sent,
            "connections": connections,
            "interfaces": interfaces,
            "errors": errors
        })

    except Exception:
        app.logger.exception("Network monitoring failed")
        return jsonify({
            "error": "Unable to retrieve network monitoring data."
        }), 500


@app.route("/api/threats", methods=["GET", "POST"])
@login_required
def api_threats():
    try:
        # Both automatic refreshes (GET) and manual scans (POST)
        # run the same detection checks.
        report = run_security_scan()

        # Save a report only when the user explicitly starts a scan.
        report_id = None
        if request.method == "POST":
            report_id = save_report(report)

        alerts = report.get("alerts", [])

        return jsonify({
            "success": True,
            "report_id": report_id,
            "scan_time": report.get("scan_time"),
            "alerts": alerts,
            "summary": {
                "total": len(alerts),
                "critical": sum(
                    1 for a in alerts if a.get("severity") == "Critical"
                ),
                "high": sum(
                    1 for a in alerts if a.get("severity") == "High"
                ),
                "medium": sum(
                    1 for a in alerts if a.get("severity") == "Medium"
                ),
                "low": sum(
                    1 for a in alerts if a.get("severity") == "Low"
                ),
                "resolved": 0
            }
        })

    except Exception:
        app.logger.exception("Threat detection API failed")
        return jsonify({
            "success": False,
            "error": "Unable to complete the threat scan."
        }), 500

@app.route("/api/file-integrity", methods=["GET"])
@login_required
def api_file_integrity():
    result = check_file_integrity(
        configured_file_paths(),
        Path(app.instance_path) / "cyberguard_file_baseline.json"
    )
    return jsonify(result)


@app.route("/api/file-integrity/baseline", methods=["POST"])
@login_required
def api_create_file_integrity_baseline():
    paths = configured_file_paths()
    if not paths:
        return jsonify({
            "success": False,
            "error": "No files configured. Set CYBERGUARD_MONITORED_FILES in .env first."
        }), 400

    result = create_file_baseline(
        paths,
        Path(app.instance_path) / "cyberguard_file_baseline.json"
    )
    return jsonify(result), (200 if result.get("success") else 400)


@app.route("/api/alerts")
@login_required
def api_alerts():
    try:
        latest_report = SecurityReport.query.order_by(
            SecurityReport.created_at.desc()
        ).first()

        alerts = []

        if latest_report and latest_report.report_data:
            try:
                report_data = json.loads(latest_report.report_data)
                alerts = report_data.get("alerts", [])
            except (ValueError, TypeError):
                app.logger.exception("Could not read saved security alerts")

        # Show the newest alerts first.
        alerts = sorted(
            alerts,
            key=lambda alert: alert.get("detected_at", ""),
            reverse=True
        )

        return jsonify({
            "success": True,
            "total": len(alerts),
            "alerts": alerts
        })

    except Exception:
        app.logger.exception("Security alerts API failed")
        return jsonify({
            "success": False,
            "error": "Unable to retrieve security alerts.",
            "alerts": []
        }), 500


@app.route("/api/processes")
@login_required
def api_processes():
    process_list, errors = get_processes()

    return jsonify({
        "processes": process_list,
        "errors": errors
    })




@app.route("/api/firewall")
@login_required
def api_firewall():
    try:
        return jsonify({
            "firewall": check_firewall()
        })

    except Exception:
        app.logger.exception("Firewall API failed")
        return jsonify({
            "error": "Unable to retrieve firewall information."
        }), 500




@app.route("/api/ip-reputation", methods=["POST"])
@login_required
def api_ip_reputation():
    try:
        data = request.get_json(silent=True)
        app.logger.warning("IP Reputation received JSON: %s", data)

        if not isinstance(data, dict):
            return jsonify({
                "status": "Error",
                "message": "Invalid request. Expected JSON data."
            }), 400

        ip_address = str(data.get("ip", "")).strip()

        if not ip_address:
            return jsonify({
                "status": "Error",
                "message": "Please enter an IP address."
            }), 400

        result = check_ip_reputation(ip_address)

        if result.get("status") == "Error":
            app.logger.warning("IP Reputation error: %s", result)
            return jsonify(result), 400

        return jsonify(result), 200

    except Exception as error:
        app.logger.exception("IP reputation lookup failed")

        return jsonify({
            "status": "Error",
            "message": "An internal error occurred during IP lookup."
        }), 500



@app.route("/api/incidents", methods=["GET", "POST"])
@login_required
def api_incidents():
    if request.method == "POST":
        data = request.get_json(silent=True) or {}

        title = str(data.get("title", "")).strip()
        description = str(data.get("description", "")).strip()
        severity = str(data.get("severity", "Medium")).title()

        if not title:
            return jsonify({"error": "Incident title is required."}), 400

        if severity not in ("Low", "Medium", "High", "Critical"):
            return jsonify({"error": "Invalid severity."}), 400

        incident = create_incident(title, description, severity)

        return jsonify({
            "success": True,
            "incident_id": incident.id
        }), 201

    all_incidents = Incident.query.order_by(
        Incident.created_at.desc()
    ).all()

    return jsonify([
        {
            "id": item.id,
            "title": item.title,
            "description": item.description,
            "severity": item.severity,
            "status": item.status,
            "created_at": item.created_at.isoformat()
        }
        for item in all_incidents
    ])


@app.route("/api/incidents/<int:incident_id>", methods=["PATCH"])
@login_required
def update_incident(incident_id):
    incident = db.session.get(Incident, incident_id)

    if not incident:
        return jsonify({"error": "Incident not found."}), 404

    data = request.get_json(silent=True) or {}
    new_status = data.get("status")

    if new_status not in ("Open", "Investigating", "Resolved", "Closed"):
        return jsonify({"error": "Invalid incident status."}), 400

    incident.status = new_status
    db.session.commit()

    return jsonify({"success": True})




@app.route("/api/login-events", methods=["GET"])
@login_required
def api_login_events():
    if platform.system().lower() != "windows":
        return jsonify({
            "success": False,
            "error": "Windows login monitoring is only supported on Windows."
        }), 400

    powershell_script = r"""
    $eventIds = @(4624, 4625, 4634, 4647, 4778, 4779)

    $events = @(
        Get-WinEvent -FilterHashtable @{
            LogName = 'Security'
            Id = $eventIds
        } -ErrorAction Stop
    )

    $results = foreach ($event in $events) {
        [xml]$xml = $event.ToXml()
        $data = @{}

        foreach ($item in $xml.Event.EventData.Data) {
            $data[[string]$item.Name] = [string]$item.InnerText
        }

        $username = $data['TargetUserName']

        if (-not $username) {
            $username = $data['SubjectUserName']
        }

        if (-not $username) {
            $username = $data['AccountName']
        }

        $ip = $data['IpAddress']

        if (-not $ip -or $ip -eq '-') {
            $ip = $data['ClientAddress']
        }

        if (-not $ip -or $ip -eq '-') {
            $ip = 'Unknown'
        }

        $status = switch ($event.Id) {
            4624 { 'Successful Login' }
            4625 { 'Failed Login' }
            4634 { 'Logged Off' }
            4647 { 'User Logged Off' }
            4778 { 'Remote Session Reconnected' }
            4779 { 'Remote Session Disconnected' }
            default { 'Other' }
        }

        [PSCustomObject]@{
            id = $event.RecordId
            event_id = $event.Id
            username = $username
            domain = $data['TargetDomainName']
            ip_address = $ip
            workstation = $data['WorkstationName']
            device = $data['WorkstationName']
            logon_type = $data['LogonType']
            status = $status
            time = $event.TimeCreated.ToString('o')
            failure_reason = $data['FailureReason']
            authentication_package = $data['AuthenticationPackageName']
        }
    }

    ConvertTo-Json -InputObject @($results) -Depth 5 -Compress
    """

    try:
        output, error = run_command([
            "powershell",
            "-NoProfile",
            "-Command",
            powershell_script
        ], timeout=120)

        if not output.strip():
            app.logger.error(
                "Windows login event query failed: %s", error
            )

            return jsonify({
                "success": False,
                "error": error or "No Windows login history was returned.",
                "events": [],
                "total": 0
            }), 500

        events = json.loads(output.strip())

        if isinstance(events, dict):
            events = [events]

        events.sort(
            key=lambda event: event.get("time") or "",
            reverse=True
        )

        successful = sum(
            1 for event in events
            if event["event_id"] == 4624
        )

        failed = sum(
            1 for event in events
            if event["event_id"] == 4625
        )

        return jsonify({
            "success": True,
            "events": events,
            "total": len(events),
            "successful_logins": successful,
            "failed_logins": failed,
            "source": "Windows Security Event Log"
        })

    except Exception:
        app.logger.exception("Windows login history retrieval failed")

        return jsonify({
            "success": False,
            "error": "Unable to retrieve Windows login history.",
            "events": [],
            "total": 0
        }), 500




@app.route("/api/ai-assistant", methods=["POST"])
@login_required
def api_ai_assistant():
    try:
        data = request.get_json(silent=True)

        if not isinstance(data, dict):
            return jsonify({
                "success": False,
                "error": "Invalid request. Please send JSON data."
            }), 400

        question = str(data.get("question", "")).strip()

        if not question:
            return jsonify({
                "success": False,
                "error": "Please enter a question."
            }), 400

        app.logger.info("AI Assistant: Received question.")

        # Use supplied context for process investigations.
        # For ordinary AI chat, generate a fresh security scan.
        supplied_context = data.get("context")

        if isinstance(supplied_context, dict) and supplied_context:
            security_context = supplied_context
        else:
            security_context = run_security_scan()

        result = ask_ai_assistant(question, security_context)

        if not isinstance(result, dict):
            app.logger.error(
                "AI provider returned an invalid result: %r", result
            )
            return jsonify({
                "success": False,
                "error": "AI provider returned an invalid response."
            }), 502

        status = str(result.get("status", "")).lower()
        answer = result.get("answer", "")

        if status not in ("completed", "success", "successful"):
            app.logger.error(
                "AI provider failed. Status: %s, response: %s",
                status,
                str(answer)[:500]
            )

            return jsonify({
                "success": False,
                "error": str(answer) or "AI provider failed.",
                "provider": result.get("provider", "Ollama")
            }), 502

        # Support either a plain string answer or a nested answer.
        if isinstance(answer, dict):
            answer = answer.get("answer", "")

        if not isinstance(answer, str) or not answer.strip():
            return jsonify({
                "success": False,
                "error": "AI provider returned an empty answer."
            }), 502

        return jsonify({
            "success": True,
            "answer": answer,
            "provider": result.get("provider", "Ollama")
        }), 200

    except Exception:
        db.session.rollback()
        app.logger.exception("AI assistant request failed")

        return jsonify({
            "success": False,
            "error": "AI assistant failed. Check the Flask terminal for details."
        }), 500


@app.route("/api/reports")
@login_required
def api_reports():
    all_reports = SecurityReport.query.order_by(
        SecurityReport.created_at.desc()
    ).limit(100).all()

    return jsonify([
        {
            "id": report.id,
            "created_at": report.created_at.isoformat()
        }
        for report in all_reports
    ])


@app.route("/api/reports/<int:report_id>/download")
@login_required
def download_report(report_id):
    record = db.session.get(SecurityReport, report_id)

    if not record:
        return jsonify({"error": "Report not found."}), 404

    try:
        report = json.loads(record.report_data)

        from tempfile import NamedTemporaryFile

        with NamedTemporaryFile(suffix=".pdf", delete=False) as temp:
            output_path = temp.name

        generate_pdf_report(report, output_path)

        return send_file(
            output_path,
            as_attachment=True,
            download_name=f"security-report-{report_id}.pdf",
            mimetype="application/pdf"
        )

    except ImportError:
        return jsonify({
            "error": "PDF support is not installed. Install reportlab."
        }), 500
    except Exception:
        app.logger.exception("PDF report generation failed")
        return jsonify({"error": "Could not generate PDF report."}), 500


# ---------------------------------------------------------
# 16. DATABASE INITIALIZATION AND START APPLICATION
# ---------------------------------------------------------

with app.app_context():
    db.create_all()

print("\n--- REGISTERED VULNERABILITY ROUTES ---")

for rule in app.url_map.iter_rules():
    if "vulnerabilit" in rule.rule:
        print(rule, rule.methods, rule.endpoint)

print("---------------------------------------\n")
if __name__ == "__main__":
    port = int(os.getenv("PORT", "5000"))
    debug_mode = os.getenv("FLASK_DEBUG", "False").lower() == "true"

    # Local-only by default. Use a production WSGI server for deployment.
    app.run(
        host="127.0.0.1",
        port=port,
        debug=debug_mode
    )
