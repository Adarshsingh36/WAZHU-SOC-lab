from sqlalchemy import select

from app.schemas.incident import IncidentCreate
from app.services.alert_collector import fetch_alerts
from app.services.alert_normalizer import normalize_alert
from app.services.event_correlator import correlate_file_event
from app.services.detection_engine import analyze_event
from app.services.incident_service import create_incident
from app.db.database import SessionLocal
from app.models.incident import Incident


def ingest_wazuh_alerts(limit: int = 100, minimum_score: int = 30) -> dict:
    if not 1 <= limit <= 1000:
        raise ValueError("Limit must be between 1 and 1000.")
    if not 0 <= minimum_score <= 100:
        raise ValueError("Minimum score must be between 0 and 100.")

    result = fetch_alerts(size=limit)
    db = SessionLocal()

    created = 0
    skipped = 0
    errors = []

    try:
        for alert in result["alerts"]:
            try:
                event = normalize_alert(alert)
                event = correlate_file_event(event)
                analysis = analyze_event(event)

                if analysis["risk_score"] < minimum_score:
                    skipped += 1
                    continue

                severity = analysis["risk_level"]
                if severity not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
                    severity = "LOW"

                payload = IncidentCreate(
                    source_alert_id=event.alert_id,
                    title=event.description or f"Wazuh rule {event.rule_id or 'unknown'}",
                    description=(
                        f"Automatically created from Wazuh alert. "
                        f"Detection verdict: {analysis['verdict']}."
                    ),
                    hostname=event.hostname,
                    agent_id=event.agent_id,
                    rule_id=event.rule_id,
                    severity=severity,
                    risk_score=analysis["risk_score"],
                    mitre_ids=event.mitre_ids,
                    findings=analysis["findings"],
                    evidence={
                        "timestamp": event.timestamp,
                        "windows_event_id": event.windows_event_id,
                        "wazuh_severity": event.rule_level,
                        "process_name": event.process_name,
                        "process_id": event.process_id,
                        "process_guid": event.process_guid,
                        "command_line": event.command_line,
                        "parent_process": event.parent_process,
                        "parent_process_id": event.parent_process_id,
                        "parent_process_guid": event.parent_process_guid,
                        "parent_command_line": event.parent_command_line,
                        "target_filename": event.target_filename,
                        "correlation_status": event.correlation_status,
                        "username": event.username,
                        "source_ip": event.source_ip,
                        "destination_ip": event.destination_ip,
                        "raw_alert": event.raw_event,
                    },
                )

                if event.alert_id:
                    existing = db.scalar(
                        select(Incident).where(
                            Incident.source_alert_id == event.alert_id
                        )
                    )
                    if existing:
                        skipped += 1
                        continue

                create_incident(db, payload)
                created += 1

            except Exception as exc:
                db.rollback()
                errors.append({
                    "alert_id": alert.get("id"),
                    "error": str(exc),
                })

    finally:
        db.close()

    return {
        "wazuh_total_alerts": result["total"],
        "alerts_fetched": result["count"],
        "incidents_created": created,
        "alerts_skipped": skipped,
        "errors": errors,
        "minimum_risk_score": minimum_score,
    }
