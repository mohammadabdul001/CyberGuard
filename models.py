from datetime import datetime, timezone
from flask_sqlalchemy import SQLAlchemy
from flask_login import UserMixin
from werkzeug.security import generate_password_hash, check_password_hash

db = SQLAlchemy()


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), default="user")  # user or admin
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    is_active = db.Column(db.Boolean, default=True)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)


class LoginHistory(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), nullable=False)
    result = db.Column(db.String(20), nullable=False)  # success or failed
    source_ip = db.Column(db.String(45), nullable=True)
    detail = db.Column(db.String(255), nullable=True)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))


class SecurityAlert(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, nullable=False)
    severity = db.Column(db.String(20), nullable=False)  # critical, high, medium, low
    category = db.Column(db.String(50), nullable=False)
    status = db.Column(db.String(20), default="open")  # open, resolved
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    resolved_at = db.Column(db.DateTime, nullable=True)
    resolved_by = db.Column(db.String(80), nullable=True)


class SecurityIncident(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, nullable=False)
    severity = db.Column(db.String(20), nullable=False)
    category = db.Column(db.String(50), nullable=False)
    status = db.Column(db.String(20), default="Open")  # Open, Investigating, Resolved
    recommendation = db.Column(db.Text, nullable=True)
    note = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc)
    )


class ScanReport(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    scan_time = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    report_file = db.Column(db.String(200), nullable=True)
    total_connections = db.Column(db.Integer, default=0)
    listening_ports = db.Column(db.Integer, default=0)
    established_connections = db.Column(db.Integer, default=0)
    warnings_count = db.Column(db.Integer, default=0)
    threats_count = db.Column(db.Integer, default=0)
    firewall_status = db.Column(db.String(50), nullable=True)
    raw_data = db.Column(db.Text, nullable=True)


class IPReputationHistory(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    ip_address = db.Column(db.String(45), nullable=False)
    reputation = db.Column(db.String(50), nullable=True)
    score = db.Column(db.Integer, nullable=True)
    source = db.Column(db.String(50), nullable=True)
    details = db.Column(db.Text, nullable=True)
    checked_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))


class VulnerabilityResult(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    package_name = db.Column(db.String(100), nullable=False)
    installed_version = db.Column(db.String(50), nullable=True)
    fixed_version = db.Column(db.String(50), nullable=True)
    severity = db.Column(db.String(20), nullable=True)
    advisory = db.Column(db.Text, nullable=True)
    tool = db.Column(db.String(50), nullable=True)
    scanned_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))


class AIConversationHistory(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, nullable=True)
    question = db.Column(db.Text, nullable=False)
    answer = db.Column(db.Text, nullable=False)
    mode = db.Column(db.String(50), nullable=True)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
