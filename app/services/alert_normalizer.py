from app.models.security_event import SecurityEvent


def normalize_alert(alert: dict) -> SecurityEvent:
    agent = alert.get("agent", {})
    manager = alert.get("manager", {})
    rule = alert.get("rule", {})
    mitre = rule.get("mitre", {})

    data = alert.get("data", {})
    windows = data.get("win", {})
    eventdata = windows.get("eventdata", {})
    system = windows.get("system", {})

    event_id = system.get("eventID")

    return SecurityEvent(
        alert_id=alert.get("id"),
        timestamp=alert.get("timestamp") or alert.get("@timestamp"),

        agent_id=agent.get("id"),
        hostname=system.get("computer") or agent.get("name"),
        agent_ip=agent.get("ip"),
        manager=manager.get("name"),

        rule_id=str(rule["id"]) if rule.get("id") is not None else None,
        rule_level=rule.get("level"),
        description=rule.get("description"),
        groups=rule.get("groups", []),

        mitre_ids=mitre.get("id", []),
        mitre_techniques=mitre.get("technique", []),
        mitre_tactics=mitre.get("tactic", []),

        windows_event_id=str(event_id) if event_id is not None else None,
        event_provider=system.get("providerName"),
        event_channel=system.get("channel"),

        process_name=eventdata.get("image"),
        process_id=str(eventdata["processId"]) if eventdata.get("processId") is not None else None,
        process_guid=eventdata.get("processGuid"),
        command_line=eventdata.get("commandLine"),
        parent_process=eventdata.get("parentImage"),
        parent_process_id=str(eventdata["parentProcessId"]) if eventdata.get("parentProcessId") is not None else None,
        parent_process_guid=eventdata.get("parentProcessGuid"),
        parent_command_line=eventdata.get("parentCommandLine"),

        target_filename=eventdata.get("targetFilename"),

        username=eventdata.get("user"),
        source_ip=eventdata.get("sourceIp"),
        destination_ip=eventdata.get("destinationIp"),
        hashes=eventdata.get("hashes"),

        raw_event=alert,
    )
