from app.models.security_event import SecurityEvent
from app.services.alert_collector import fetch_process_creation_event


def correlate_file_event(event: SecurityEvent) -> SecurityEvent:
    """Enrich Sysmon file-creation events using their originating process."""

    if event.windows_event_id != "11":
        return event

    if not event.process_guid or not event.agent_id:
        event.correlation_status = "MISSING_PROCESS_GUID"
        return event

    process_alert = fetch_process_creation_event(
        process_guid=event.process_guid,
        agent_id=event.agent_id,
    )

    if not process_alert:
        # Event ID 11 may still contain useful process context.
        if event.process_name or event.process_id:
            event.correlation_status = "PARTIAL"
        else:
            event.correlation_status = "NOT_FOUND"
        return event

    eventdata = (
        process_alert.get("data", {})
        .get("win", {})
        .get("eventdata", {})
    )

    event.process_name = event.process_name or eventdata.get("image")
    event.process_id = event.process_id or (
        str(eventdata["processId"])
        if eventdata.get("processId") is not None else None
    )
    event.command_line = event.command_line or eventdata.get("commandLine")
    event.parent_process = event.parent_process or eventdata.get("parentImage")
    event.parent_process_id = event.parent_process_id or (
        str(eventdata["parentProcessId"])
        if eventdata.get("parentProcessId") is not None else None
    )
    event.parent_process_guid = (
        event.parent_process_guid or eventdata.get("parentProcessGuid")
    )
    event.parent_command_line = (
        event.parent_command_line or eventdata.get("parentCommandLine")
    )
    event.username = event.username or eventdata.get("user")
    event.hashes = event.hashes or eventdata.get("hashes")

    event.correlation_status = "MATCHED"
    return event
