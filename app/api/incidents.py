from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.db.database import get_db
from app.schemas.incident import (
    IncidentCreate,
    IncidentNoteCreate,
    IncidentNoteRead,
    IncidentRead,
    IncidentStatusUpdate,
    IncidentAssignmentUpdate,
    ResponseQueueItem,
)
from app.services import incident_service

router = APIRouter(prefix="/api/incidents", tags=["Incidents"])


@router.post("", response_model=IncidentRead, status_code=status.HTTP_201_CREATED)
def create_incident(payload: IncidentCreate, db: Session = Depends(get_db)):
    return incident_service.create_incident(db, payload)


@router.get("", response_model=list[IncidentRead])
def get_incidents(
    status_filter: str | None = Query(default=None, alias="status"),
    severity: str | None = None,
    channel: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
):
    return incident_service.list_incidents(
    db,
    status_filter,
    severity,
    limit,
    channel,
)


@router.get("/stats")
def get_incident_stats(db: Session = Depends(get_db)):
    return incident_service.incident_statistics(db)


@router.get("/{incident_id}", response_model=IncidentRead)
def get_incident(incident_id: int, db: Session = Depends(get_db)):
    incident = incident_service.get_incident(db, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident


@router.patch("/{incident_id}/status", response_model=IncidentRead)
def change_incident_status(
    incident_id: int,
    payload: IncidentStatusUpdate,
    db: Session = Depends(get_db),
):
    incident = incident_service.get_incident(db, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident_service.update_incident_status(
        db, incident, payload.status, payload.analyst
    )


@router.post("/{incident_id}/notes", response_model=IncidentNoteRead, status_code=201)
def create_incident_note(
    incident_id: int,
    payload: IncidentNoteCreate,
    db: Session = Depends(get_db),
):
    incident = incident_service.get_incident(db, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident_service.add_incident_note(
        db, incident, payload.analyst, payload.note
    )


from app.schemas.incident import (
    ResponseActionCreate,
    ResponseActionDecision,
    ResponseActionRead,
)


@router.post(
    "/{incident_id}/response-actions",
    response_model=ResponseActionRead,
    status_code=status.HTTP_201_CREATED,
)
def propose_response_action(
    incident_id: int,
    payload: ResponseActionCreate,
    db: Session = Depends(get_db),
):
    incident = incident_service.get_incident(db, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    return incident_service.create_response_action(
        db,
        incident,
        payload.action_type,
        payload.description,
        payload.requested_by,
    )


@router.patch(
    "/{incident_id}/response-actions/{action_id}/decision",
    response_model=ResponseActionRead,
)
def decide_response(
    incident_id: int,
    action_id: int,
    payload: ResponseActionDecision,
    db: Session = Depends(get_db),
):
    incident = incident_service.get_incident(db, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    action = incident_service.get_response_action(db, action_id)
    if not action or action.incident_id != incident_id:
        raise HTTPException(status_code=404, detail="Response action not found")

    try:
        return incident_service.decide_response_action(
            db, action, payload.decision, payload.analyst
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post(
    "/{incident_id}/response-actions/{action_id}/simulate",
    response_model=ResponseActionRead,
)
def simulate_response(
    incident_id: int,
    action_id: int,
    db: Session = Depends(get_db),
):
    incident = incident_service.get_incident(db, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    action = incident_service.get_response_action(db, action_id)
    if not action or action.incident_id != incident_id:
        raise HTTPException(status_code=404, detail="Response action not found")

    try:
        return incident_service.simulate_response_action(db, action)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
@router.get(
    "/response-actions/pending",
    response_model=list[ResponseQueueItem],
)
def get_pending_response_actions(db: Session = Depends(get_db)):
    return incident_service.list_pending_response_actions(db)
@router.patch("/{incident_id}/assignment", response_model=IncidentRead)

def assign_incident(
    incident_id: int,
    payload: IncidentAssignmentUpdate,
    db: Session = Depends(get_db),
):
    incident = incident_service.get_incident(db, incident_id)

    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    return incident_service.assign_incident(
        db,
        incident,
        payload.assigned_to,
        payload.assigned_by,
    )
