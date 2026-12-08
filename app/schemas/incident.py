from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


Severity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
IncidentStatus = Literal["OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"]


class IncidentCreate(BaseModel):
    source_alert_id: str | None = None
    title: str = Field(min_length=1, max_length=255)
    description: str | None = None
    hostname: str | None = None
    agent_id: str | None = None
    rule_id: str | None = None
    severity: Severity = "LOW"
    risk_score: int = Field(default=0, ge=0, le=100)
    mitre_ids: list[str] = Field(default_factory=list)
    findings: list[dict[str, Any]] = Field(default_factory=list)
    evidence: dict[str, Any] = Field(default_factory=dict)


class IncidentStatusUpdate(BaseModel):
    status: IncidentStatus
    analyst: str = Field(default="SOC Analyst", min_length=1, max_length=120)


class IncidentAssignmentUpdate(BaseModel):
    assigned_to: str | None = Field(default=None, max_length=120)
    assigned_by: str = Field(default="SOC Analyst", min_length=1, max_length=120)


class IncidentAssignmentHistoryRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    previous_assignee: str | None
    new_assignee: str | None
    assigned_by: str
    created_at: datetime

class IncidentNoteCreate(BaseModel):
    analyst: str = Field(default="SOC Analyst", max_length=120)
    note: str = Field(min_length=1)


class IncidentNoteRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    analyst: str
    note: str
    created_at: datetime


class IncidentStatusHistoryRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    previous_status: str | None
    new_status: str
    analyst: str
    created_at: datetime


class IncidentRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    source_alert_id: str | None
    title: str
    description: str | None
    hostname: str | None
    agent_id: str | None
    rule_id: str | None
    severity: str
    risk_score: int
    status: str
    assigned_to: str | None = None
    channel: str
    mitre_ids: list[str]
    findings: list[dict[str, Any]]
    evidence: dict[str, Any]
    created_at: datetime
    updated_at: datetime
    notes: list[IncidentNoteRead] = Field(default_factory=list)
    status_history: list[IncidentStatusHistoryRead] = Field(default_factory=list)
    assignment_history: list[IncidentAssignmentHistoryRead] = Field(default_factory=list)
    response_actions: list[ResponseActionRead] = Field(default_factory=list)

ResponseActionStatus = Literal["PENDING", "APPROVED", "REJECTED", "SIMULATED"]


class ResponseActionCreate(BaseModel):
    action_type: str = Field(min_length=1, max_length=80)
    description: str = Field(min_length=1, max_length=2000)
    requested_by: str = Field(default="SOC Analyst", min_length=1, max_length=120)


class ResponseActionDecision(BaseModel):
    decision: Literal["APPROVED", "REJECTED"]
    analyst: str = Field(default="SOC Analyst", min_length=1, max_length=120)


class ResponseActionRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    incident_id: int
    action_type: str
    description: str
    status: ResponseActionStatus
    requested_by: str
    decision_by: str | None
    decision_at: datetime | None
    result: dict[str, Any]
    created_at: datetime
    simulated_at: datetime | None
class ResponseQueueItem(BaseModel):
    id: int
    incident_id: int
    incident_title: str
    hostname: str | None
    severity: str
    risk_score: int
    action_type: str
    description: str
    status: ResponseActionStatus
    requested_by: str
    created_at: datetime
