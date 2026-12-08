from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.models.incident import (
    Incident,
    IncidentNote,
    IncidentStatusHistory,
    IncidentAssignmentHistory,

)
from app.schemas.incident import IncidentCreate


def create_incident(db: Session, payload: IncidentCreate) -> Incident:
    if payload.source_alert_id:
        existing = db.scalar(
            select(Incident)
            .options(
                selectinload(Incident.notes),
                selectinload(Incident.status_history),
            )
            .where(Incident.source_alert_id == payload.source_alert_id)
        )
        if existing:
            return existing

    incident = Incident(**payload.model_dump())
    db.add(incident)
    db.flush()

    db.add(
        IncidentStatusHistory(
            incident_id=incident.id,
            previous_status=None,
            new_status=incident.status,
            analyst="System",
        )
    )

    db.commit()
    return get_incident(db, incident.id)


def get_incident(db: Session, incident_id: int) -> Incident | None:
    return db.scalar(
        select(Incident)
        .options(
            selectinload(Incident.notes),
            selectinload(Incident.status_history),
            selectinload(Incident.response_actions),
            selectinload(Incident.assignment_history),  
   
   )
        .where(Incident.id == incident_id)
    )


def list_incidents(
    db: Session,
    status: str | None = None,
    severity: str | None = None,
    limit: int = 100,
    channel: str | None = None,
) -> list[Incident]:
    query = (
        select(Incident)
        .options(
            selectinload(Incident.notes),
            selectinload(Incident.status_history),
            selectinload(Incident.response_actions),
            selectinload(Incident.assignment_history),
            )
        .order_by(Incident.created_at.desc())
    )
    if status:
        query = query.where(Incident.status == status)
    if severity:
        query = query.where(Incident.severity == severity)
    if channel:
        query = query.where(Incident.channel == channel)
    return list(db.scalars(query.limit(limit)).unique().all())


def update_incident_status(
    db: Session,
    incident: Incident,
    new_status: str,
    analyst: str = "SOC Analyst",
) -> Incident:
    if incident.status == new_status:
        return get_incident(db, incident.id)

    previous_status = incident.status
    incident.status = new_status
    if new_status == "INVESTIGATING":
        incident.channel = "INVESTIGATION"
    elif new_status in {"RESOLVED", "FALSE_POSITIVE"}:
        incident.channel = "CLOSED"
    else:
        incident.channel = "MAIN"
    db.add(
        IncidentStatusHistory(
            incident_id=incident.id,
            previous_status=previous_status,
            new_status=new_status,
            analyst=analyst,
        )
    )

    db.commit()
    return get_incident(db, incident.id)


def add_incident_note(
    db: Session,
    incident: Incident,
    analyst: str,
    note: str,
) -> IncidentNote:
    entry = IncidentNote(
        incident_id=incident.id,
        analyst=analyst,
        note=note,
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry


def incident_statistics(db: Session) -> dict:
    incidents = list(db.scalars(select(Incident)).all())
    return {
        "total": len(incidents),
        "open": sum(item.status == "OPEN" for item in incidents),
        "investigating": sum(item.status == "INVESTIGATING" for item in incidents),
        "resolved": sum(item.status == "RESOLVED" for item in incidents),
        "false_positive": sum(item.status == "FALSE_POSITIVE" for item in incidents),
        "by_severity": {
            level: sum(item.severity == level for item in incidents)
            for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
        },
    }


def create_response_action(
    db: Session,
    incident: Incident,
    action_type: str,
    description: str,
    requested_by: str,
):
    from app.models.incident import IncidentResponseAction

    action = IncidentResponseAction(
        incident_id=incident.id,
        action_type=action_type,
        description=description,
        requested_by=requested_by,
        status="PENDING",
        result={"mode": "SIMULATION_ONLY"},
    )
    db.add(action)
    db.commit()
    db.refresh(action)
    return action


def decide_response_action(
    db: Session,
    action,
    decision: str,
    analyst: str,
):
    from datetime import datetime, timezone

    if action.status != "PENDING":
        raise ValueError(
            f"Action cannot be decided because its current status is {action.status}."
        )

    action.status = decision
    action.decision_by = analyst
    action.decision_at = datetime.now(timezone.utc)
    action.result = {
        "mode": "SIMULATION_ONLY",
        "decision": decision,
        "message": (
            "Approved for simulation. No endpoint action has been executed."
            if decision == "APPROVED"
            else "Action rejected. No endpoint action was executed."
        ),
    }

    db.commit()
    db.refresh(action)
    return action


def simulate_response_action(db: Session, action):
    from datetime import datetime, timezone

    if action.status != "APPROVED":
        raise ValueError("Only an approved response action can be simulated.")

    action.status = "SIMULATED"
    action.simulated_at = datetime.now(timezone.utc)
    action.result = {
        "mode": "SIMULATION_ONLY",
        "success": True,
        "message": (
            "Simulation completed successfully. "
            "No command was sent and no endpoint was modified."
        ),
        "simulated_action": action.action_type,
    }

    db.commit()
    db.refresh(action)
    return action


def get_response_action(db: Session, action_id: int):
    from app.models.incident import IncidentResponseAction

    return db.scalar(
        select(IncidentResponseAction).where(
            IncidentResponseAction.id == action_id
        )
    )

def list_pending_response_actions(db: Session) -> list[dict]:
    from app.models.incident import IncidentResponseAction

    results = db.execute(
        select(IncidentResponseAction, Incident)
        .join(
            Incident,
            Incident.id == IncidentResponseAction.incident_id,
        )
        .where(IncidentResponseAction.status == "PENDING")
        .order_by(IncidentResponseAction.created_at.asc())
    ).all()

    return [
        {
            "id": action.id,
            "incident_id": incident.id,
            "incident_title": incident.title,
            "hostname": incident.hostname,
            "severity": incident.severity,
            "risk_score": incident.risk_score,
            "action_type": action.action_type,
            "description": action.description,
            "status": action.status,
            "requested_by": action.requested_by,
            "created_at": action.created_at,
        }
        for action, incident in results
    ]


def assign_incident(
    db: Session,
    incident: Incident,
    assigned_to: str | None,
    assigned_by: str,
) -> Incident:
    previous_assignee = incident.assigned_to

    if previous_assignee == assigned_to:
        return get_incident(db, incident.id)

    history = IncidentAssignmentHistory(
        incident_id=incident.id,
        previous_assignee=previous_assignee,
        new_assignee=assigned_to,
        assigned_by=assigned_by,
    )

    incident.assigned_to = assigned_to

    db.add(history)
    db.commit()

    return get_incident(db, incident.id)
