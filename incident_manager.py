"""Incident manager: create, list, update security incidents."""

from datetime import datetime, timezone


def create_incident(db, title, description, severity, category, recommendation=""):
    from models import SecurityIncident
    incident = SecurityIncident(
        title=title,
        description=description,
        severity=severity,
        category=category,
        recommendation=recommendation,
        status="Open",
    )
    db.session.add(incident)
    db.session.commit()
    return incident


def list_incidents(db, limit=50):
    from models import SecurityIncident
    return SecurityIncident.query.order_by(
        SecurityIncident.id.desc()
    ).limit(limit).all()


def update_incident(db, incident_id, status, note=""):
    from models import SecurityIncident
    incident = SecurityIncident.query.get(incident_id)
    if incident:
        incident.status = status
        if note:
            incident.note = note
        incident.updated_at = datetime.now(timezone.utc)
        db.session.commit()
        return True
    return False
