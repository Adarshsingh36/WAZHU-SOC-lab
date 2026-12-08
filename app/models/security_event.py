from pydantic import BaseModel, Field
from typing import Any


class SecurityEvent(BaseModel):
    alert_id: str | None = None
    timestamp: str | None = None

    agent_id: str | None = None
    hostname: str | None = None
    agent_ip: str | None = None
    manager: str | None = None

    rule_id: str | None = None
    rule_level: int | None = None
    description: str | None = None
    groups: list[str] = Field(default_factory=list)

    mitre_ids: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    mitre_tactics: list[str] = Field(default_factory=list)

    windows_event_id: str | None = None
    event_provider: str | None = None
    event_channel: str | None = None

    process_name: str | None = None
    process_id: str | None = None
    process_guid: str | None = None
    command_line: str | None = None
    parent_process: str | None = None
    parent_process_id: str | None = None
    parent_process_guid: str | None = None
    parent_command_line: str | None = None

    target_filename: str | None = None
    correlation_status: str = "NOT_APPLICABLE"

    username: str | None = None
    source_ip: str | None = None
    destination_ip: str | None = None

    hashes: str | None = None
    raw_event: dict[str, Any] = Field(default_factory=dict)
